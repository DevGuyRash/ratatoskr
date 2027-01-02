//! The endpoint side of a bound use (PRD §7.11): a passport signed by the endpoint's own
//! execution cell, the creator-policy token held for this endpoint, and the gate facts as the
//! endpoint's SDK states them. The custodian decides; this never sees the credential. The
//! workers that use a sealed credential of their own (bridge and notify transports, the link
//! shortener) share it.
use crate::{Error, Result, custody::CustodianPeer, ops::DispatchContext, secret_state};
use rand_core::OsRng;
use rtk_crypto::{KeyClass, SigningKey};
use rtk_custodian::{
    CellKind,
    protocol::{GateAnswer, GateCall, UseCall},
};
use rtk_env::log::{Step, note};
use rtk_proto::{UseEffect, UseRequest};
use rtk_secrets::policy::UseClause;
use rtk_types::{DurationMs, HasOutcome, Outcome, SecretHandleId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

/// A cell attestation lasts this long and is renewed a minute before it lapses.
use rtk_sdk::secret_driver::bound::CELL_LIFETIME;

/// The custodian as a use reaches it: the daemon's custodian peer, or a platform transport's
/// gate.
pub(crate) trait UseGate: Send + Sync {
    fn ask(&self, call: GateCall) -> impl Future<Output = Result<GateAnswer>> + Send;
}

impl UseGate for CustodianPeer {
    async fn ask(&self, call: GateCall) -> Result<GateAnswer> {
        self.gate(call).await
    }
}

/// The platform credential `handle`, created here or received from whoever holds the account.
pub(crate) async fn usable(
    context: &DispatchContext,
    handle: SecretHandleId,
) -> Result<secret_state::Usable> {
    let runtime = context.endpoint()?;
    secret_state::Usable::load(
        &context.state_dir,
        handle,
        runtime.principal(),
        runtime.endpoint(),
    )
    .await
}

/// The journal's receipt for the attempt that `request` names, if it names one.
pub(crate) async fn attempt_proof(
    runtime: &crate::endpoint::EndpointRuntime,
    request: &rtk_proto::UseRequest,
) -> Result<Option<Box<rtk_proto::custody::AttemptProof>>> {
    if !matches!(request.effect, UseEffect::Journaled { .. }) {
        return Ok(None);
    }
    let client = runtime.sequencer().await?;
    client
        .attempt_proof(request)
        .await
        .map_err(crate::ops::domain)
}

/// Refuse a use of `clause` where the space asks for a higher enforcement class than this device
/// declares, or than `path`, the class this one use really has: a tool that `rtk run` confined has
/// X2, and a use this daemon makes for an unconfined caller or a worker X1 (§6.15, §12.6).
pub(crate) async fn require_path(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    clause: &UseClause,
    budget: rtk_secrets::budget::BudgetMode,
    path: rtk_types::EnforcementClass,
) -> Result<()> {
    endpoint
        .require_mechanisms(crate::ops::withdrawal::use_mechanisms(
            &clause.form,
            budget,
        )?)
        .await
        .map_err(crate::ops::domain)?;
    require_member(endpoint, space).await?;
    let limits = endpoint
        .secret_delivery_constraints(space)
        .await
        .map_err(|error| Error::refused(error.outcome(), "the space's limits on secrets"))?;
    limits
        .admits(path, &clause.name, clause.class)
        .map_err(|outcome| {
            let reason = if outcome == Outcome::PolicyDenied {
                "this space allows a contained use only where its authority names it for the member"
            } else {
                "this space takes secrets only where what uses them is confined"
            };
            Error::refused(outcome, reason)
        })
}

/// Refuse a space that takes secrets only for members of a higher enforcement class than this
/// device declares (§6.15, §12.6): nothing of it could use one there.
pub(crate) async fn require_member(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<()> {
    endpoint
        .require_secret_enforcement(space)
        .await
        .map_err(|error| {
            Error::refused(
                error.outcome(),
                "this space takes secrets only for members whose agents are confined, and this device does not declare that",
            )
        })
}

#[derive(Clone)]
struct Cell {
    id: rtk_secrets::CellId,
    key: SigningKey,
    attestation: Vec<u8>,
    valid_until: Timestamp,
}

/// One process's bound uses: the execution cell of each agent it acts for, and the handles it has
/// handed the custodian. It holds nothing of the daemon, which every call is given.
#[derive(Default)]
pub(crate) struct BoundUses {
    /// A cell is registered for one principal, whose uses alone it performs, and apart for its confined
    /// agents and for everybody else.
    cells: tokio::sync::Mutex<BTreeMap<(rtk_types::PrincipalId, bool), Cell>>,
    /// The cells of single uses whose answers nobody certified (CI-2).
    apart: tokio::sync::Mutex<Vec<Cell>>,
    /// The generations the custodian was handed in this process; it keeps them across restarts.
    held: tokio::sync::Mutex<BTreeSet<(SecretHandleId, rtk_types::Generation)>>,
}

impl BoundUses {
    /// The custodian holds the credential an activation made. Activation leaves the secret
    /// message with this endpoint, and a custodian answers a use only for a handle it was handed
    /// (PRD §7.11 S1: the creator's endpoint delivers the message to its own custodian). Handing
    /// it over again is the custodian's no-op, so this is done once for each handle a process
    /// uses and again after a restart.
    async fn hold(
        &self,
        context: &DispatchContext,
        gate: &impl UseGate,
        handle: SecretHandleId,
        record: &secret_state::Usable,
    ) -> Result<()> {
        let mut held = self.held.lock().await;
        let generation = (handle, record.policy.generation);
        if held.contains(&generation) {
            return Ok(());
        }
        let payload = record
            .payload
            .clone()
            .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "credential activation"))?;
        if let (Some(_), Some(peer)) = (context.confined().await, &context.custodian) {
            // An ordinary install takes S2 only in a cell that its keys are kept from.
            let now = context.endpoint()?.endpoint().now();
            let cell = self.cell(context, gate, now, false).await?;
            peer.accept_in_cell(payload, record.facts.clone(), cell.id)
                .await?;
            held.insert(generation);
            return Ok(());
        }
        match gate
            .ask(GateCall::Accept {
                payload,
                facts: record.facts.clone(),
            })
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential acceptance"))?
        {
            GateAnswer::Accepted(_) => {}
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "credential acceptance"));
            }
            _ => return Err(Error::malformed("credential acceptance reply")),
        }
        held.insert(generation);
        Ok(())
    }

    /// The endpoint's execution cell, registered with the custodian and renewed before it
    /// lapses. The custodian rates it by who asks (PRD §17.5): one for an agent that the launcher
    /// confined is isolated, and one for any other program is not.
    ///
    /// An answer nobody certified gets a cell of its own: kept in the shared one, it would price
    /// every byte a later use supplies (CI-1′, CI-2).
    async fn cell(
        &self,
        context: &DispatchContext,
        gate: &impl UseGate,
        now: Timestamp,
        uncertified: bool,
    ) -> Result<Cell> {
        let principal = context.endpoint()?.principal();
        let confined = context.confined().await;
        let whose = (principal, confined.is_some());
        if uncertified {
            let cell = Self::register(context, gate, now, confined).await?;
            let mut apart = self.apart.lock().await;
            apart.retain(|cell| now < cell.valid_until);
            apart.push(cell.clone());
            return Ok(cell);
        }
        let mut cells = self.cells.lock().await;
        if let Some(cell) = cells.get(&whose)
            && now.saturating_add(DurationMs::from_mins(1)) < cell.valid_until
        {
            return Ok(cell.clone());
        }
        let cell = Self::register(context, gate, now, confined).await?;
        cells.insert(whose, cell.clone());
        Ok(cell)
    }

    async fn register(
        context: &DispatchContext,
        gate: &impl UseGate,
        now: Timestamp,
        confined: Option<crate::custody::Confined>,
    ) -> Result<Cell> {
        let principal = context.endpoint()?.principal();
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let valid_until = now.saturating_add(CELL_LIFETIME);
        if let (Some(confined), Some(peer)) = (confined, &context.custodian) {
            let (id, attestation) = peer
                .isolated_cell(confined, principal, key.verifying_key(), valid_until, 0)
                .await?;
            return Ok(Cell {
                id,
                key,
                attestation,
                valid_until,
            });
        }
        let answer = gate
            .ask(GateCall::RegisterCell {
                kind: CellKind::Execution,
                principal,
                key: key.verifying_key(),
                valid_until,
                need_bits: 0,
            })
            .await
            .map_err(|error| Error::refused(error.outcome(), "execution cell"))?;
        let GateAnswer::Cell { attestation, cell } = answer else {
            return Err(match answer {
                GateAnswer::Refused(outcome) => Error::refused(outcome, "execution cell"),
                _ => Error::malformed("execution cell reply"),
            });
        };
        Ok(Cell {
            id: cell,
            key,
            attestation,
            valid_until,
        })
    }

    /// A direct use owns these cells until its last possible release. Their
    /// keys are never reused, even if the custodian is no longer reachable.
    #[cfg_attr(not(feature = "notify"), expect(dead_code))]
    pub(crate) async fn finish(&self, gate: &impl UseGate) {
        let cells = std::mem::take(&mut *self.cells.lock().await);
        let apart = std::mem::take(&mut *self.apart.lock().await);
        for cell in cells.into_values().chain(apart) {
            if !matches!(
                gate.ask(GateCall::DestroyCell { cell: cell.id }).await,
                Ok(GateAnswer::Done)
            ) {
                note!(
                    Warn,
                    Step::CellPrepare,
                    "cleanup of a secret's execution cell was not confirmed; the cell ends by its time"
                );
            }
        }
    }

    /// Record a policy refusal without ever giving the custodian a performable request.
    pub(crate) async fn record_denial(
        &self,
        context: &DispatchContext,
        gate: &impl UseGate,
        record: &secret_state::Usable,
        name: &str,
        request_id: rtk_types::RequestId,
        behalf: Option<rtk_types::PrincipalId>,
    ) -> Result<()> {
        let runtime = context.endpoint()?;
        let handle = record.policy.handle;
        self.hold(context, gate, handle, record).await?;
        rtk_sdk::secret_driver::bound::record_denial(
            runtime.endpoint(),
            &crate::secret_register::Transport(gate),
            (record.space, handle),
            name,
            request_id,
            behalf,
        )
        .await
        .map_err(crate::ops::domain)
    }

    /// The signed call for one use of the clause `name` of the secret `handle`, with the
    /// adapter's parameters in their RCE encoding, and the secret's record. `behalf` is this
    /// endpoint's own delegate that asked for it, which the use ledger names.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call(
        &self,
        context: &DispatchContext,
        gate: &impl UseGate,
        handle: SecretHandleId,
        name: &str,
        parameters: Vec<u8>,
        content: Option<Vec<u8>>,
        effect: UseEffect,
        space: Option<(rtk_types::SpaceId, rtk_types::RequestId)>,
        behalf: Option<rtk_types::PrincipalId>,
    ) -> Result<(UseCall, secret_state::Usable)> {
        let runtime = context.endpoint()?;
        let endpoint = runtime.endpoint();
        let record = usable(context, handle).await?;
        let Some(clause) = record.policy.uses.iter().find(|clause| clause.name == name) else {
            let request = space.map(|(_, request)| request).unwrap_or_else(|| {
                let mut id = [0; 16];
                rand_core::RngCore::fill_bytes(&mut OsRng, &mut id);
                rtk_types::RequestId::from_bytes(id)
            });
            if let Err(failure) = self
                .record_denial(context, gate, &record, name, request, behalf)
                .await
            {
                note!(
                    Warn,
                    Step::Custodian,
                    "a refused secret use is not on record",
                    handle = record.policy.handle,
                    request,
                    outcome = failure.outcome()
                );
            }
            return Err(Error::denied("credential has no such use"));
        };
        secret_state::require_bound(
            runtime.enrolls_as(),
            matches!(clause.form, rtk_secrets::policy::UseForm::Bound { .. }),
        )?;
        crate::secret_ends::require_standing(&runtime, record.gift).await?;
        require_path(
            endpoint,
            record.space,
            clause,
            record.policy.budget.mode,
            context.classes.enforcement,
        )
        .await?;
        self.hold(context, gate, handle, &record).await?;
        let carried = crate::secret_reception::carry_feed(
            &runtime,
            gate,
            record.space,
            handle,
            record.policy.carry_key.as_ref().map(|_| record.gift),
        )
        .await;
        #[cfg(any(feature = "notify", all(any(unix, windows), feature = "egress-proxy")))]
        if let Err(error) = &carried
            && error.outcome() == Outcome::PolicyInputStale
            && let Some(peer) = context.custodian.as_ref()
        {
            return Err(peer.refusal(Outcome::PolicyInputStale));
        }
        carried?;
        // Once: the lock it takes may be held while something waits for the broker.
        if !record.facts.held_before {
            secret_state::note_held(&context.state_dir, handle, record.policy.generation).await?;
        }
        let state = endpoint
            .secret_use_state(record.gift)
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential gate facts"))?;
        let now = endpoint.now();
        let Cell {
            key, attestation, ..
        } = self
            .cell(
                context,
                gate,
                now,
                clause.class == rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra3),
            )
            .await?;
        let mut nonce = [0; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
        let (space, request_id) = space.unwrap_or_else(|| {
            let mut id = [0; 16];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut id);
            (record.space, rtk_types::RequestId::from_bytes(id))
        });
        let request = UseRequest {
            handle,
            use_name: clause.name.clone(),
            parameters,
            space,
            request_id,
            effect,
            clause: clause.name.clone(),
            nonce,
            cell_key: key.verifying_key(),
            attestation,
            on_behalf_of: behalf,
        };
        let revoked = runtime.revoked_among(record.sources.clone()).await?;
        let token = record.credential(
            runtime.policy_keys(false).await?.as_ref(),
            runtime.principal(),
            key.verifying_key().to_bytes(),
            now,
            runtime
                .endpoint()
                .security_bounds()
                .await
                .map_err(crate::ops::domain)?
                .longest_token(true),
        )?;
        let attempt = attempt_proof(&runtime, &request).await?;
        let call = rtk_sdk::secret_driver::bound::signed_call(
            &key,
            request,
            state,
            context.classes.enforcement,
            revoked,
            record.grant(&clause.name).cloned(),
            token,
            content,
            attempt,
        )
        .map_err(crate::ops::domain)?;
        Ok((call, record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::{EndpointRuntime, EnrollAs};
    use rtk_secrets::{
        budget::{BudgetMode, BudgetPolicy},
        custody::CapabilityEvidence,
        policy::{Acknowledgments, ContainedForm, Destination, Reveal, UseForm, UsePolicy},
    };
    use rtk_types::*;
    use std::sync::Arc;

    /// A custodian that must not hear of the use.
    struct Unasked;
    impl UseGate for Unasked {
        async fn ask(&self, _: GateCall) -> Result<GateAnswer> {
            panic!("the custodian was asked")
        }
    }

    const NAME: &str = "bound:bridge-platform:send";

    /// A secret somebody sealed to this endpoint, whose use has the name of a bridge's bound one and
    /// the form of a tool's: names are the creator's.
    fn received(space: SpaceId, me: PrincipalId, now: Timestamp) -> secret_state::Received {
        let handle = SecretHandleId::from_bytes([1; 16]);
        let expires = now.saturating_add(DurationMs::from_hours(1));
        let seed = zeroize::Zeroizing::new([2; 32]);
        secret_state::Received {
            sources: vec![],
            disclosure: Default::default(),
            gift: rtk_sdk::SecretGift {
                space,
                handle,
                creator: me,
                device: DeviceId::from_bytes([3; 16]),
                generation: Generation(1),
                after: Seq(0),
                expires,
            },
            message: MessageRef {
                space,
                seq: Seq(1),
                header_digest: HeaderDigest::from_bytes([4; 32]),
            },
            accepted: true,
            policy: UsePolicy {
                handle,
                lineage: LineageId::from_bytes([1; 16]),
                creator: me,
                generation: Generation(1),
                evidence: CapabilityEvidence {
                    kind: SecretKind::Token,
                    recognized_kind: None,
                    policy_decrypts: false,
                    policy_mints: false,
                    destination_mints: false,
                    issuer_scope_mints: false,
                    creator_declares_minting: false,
                    production: false,
                },
                recipients: Vec::new(),
                uses: vec![UseClause {
                    name: NAME.into(),
                    form: UseForm::Contained {
                        form: ContainedForm::HttpHeader,
                        position: "authorization".into(),
                        method: None,
                        path_prefix: None,
                    },
                    destination: Destination::Origin {
                        origin: "https://example.org".into(),
                        identity_pin: [3; 32],
                    },
                    class: UseClass::Mediated(MraClass::Mra4),
                    parameters: Default::default(),
                    effect: EffectClass::E1,
                    charged: false,
                    response_alphabet: rtk_secrets::ledger::Charge::bits(1).unwrap(),
                    rate: None,
                    twin: None,
                }],
                relay: None,
                depth: 0,
                budget: BudgetPolicy {
                    carry: None,
                    grown: None,
                    mode: BudgetMode::None,
                    count: None,
                    slices: Vec::new(),
                },
                expires,
                reveal: Reveal::Never,
                acknowledgments: Acknowledgments::default(),
                high_value: false,
                require_charged: false,
                require_attested: false,
                q_l: None,
                carry_key: None,
                leak_holders: None,
                revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
            },
            payload: Some(rtk_proto::SecretPayload {
                handle: SecretHandle::new(
                    handle,
                    "credential".into(),
                    SecretKind::Token,
                    Vec::new(),
                    None,
                    expires,
                    Vec::new(),
                ),
                envelopes: Vec::new(),
                policy: Vec::new(),
                authority: None,
            }),
            facts: rtk_custodian::protocol::AcceptFacts {
                repair: None,
                standing: None,
                creator_root: rtk_policy::CapabilityIssuer::from_bytes(&seed)
                    .root()
                    .unwrap(),
                space,
                sequencer: None,
                origin: rtk_proto::IngestOrigin::Import,
                relay_signers: Vec::new(),
                activation: None,
                recipient_root: None,
                held_before: false,
            },
            grants: Vec::new(),
            issuer: rtk_crypto::HpkeEnvelope {
                enc: [0; 32],
                ciphertext: Vec::new(),
            },
        }
    }

    /// What a bound use asks of the daemon, for the endpoint in `state`.
    fn context(state: &std::path::Path, runtime: EndpointRuntime) -> DispatchContext {
        let pool = rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap());
        DispatchContext {
            endpoint: Some(Arc::new(runtime)),
            config: crate::config::ConfigStore::open(
                state.join("daemon.toml"),
                Default::default(),
                Arc::new(pool.unwrap()),
            )
            .unwrap(),
            classes: rtk_api::dto::ClassReport {
                construction_id: None,
                enforcement: EnforcementClass::X0,
                custodian: CustodianClass::Sc3,
                controller: ControllerSeparation::Cc3,
                delegate: DelegateClass::D2,
                basis: rtk_api::dto::ClassBasis::Declared,
                s2_guidance: None,
                x2_unavailable: None,
                unavailable: vec![],
            },
            running: vec![],
            peers: vec![],
            custodian: None,
            state_dir: state.to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes: tokio::sync::watch::channel(0).0,
            tokens: rtk_ipc::TokenRegistry::new(),
            agents: Default::default(),
            caller: None,
            lifecycle: Default::default(),
        }
    }

    /// §17.5: the form of a use decides, and not what it is called. Another endpoint gets past this
    /// rule to the next one: the secret is of a space it is not in, so it is over.
    #[tokio::test]
    async fn a_bridge_signs_no_use_that_only_has_the_name_of_a_bound_one() {
        let bridge = EnrollAs::Bridge("Acme Bridges".parse().unwrap());
        for (who, refused) in [
            (
                bridge,
                Outcome::SecretUseDenied {
                    reason: Some(SecretUseDeniedReason::OutsideAdapter),
                },
            ),
            (EnrollAs::Agent, Outcome::SecretUseDenied { reason: None }),
        ] {
            let state = rtk_testkit::private_tempdir().unwrap();
            let runtime = EndpointRuntime::open_as(state.path(), &who).await.unwrap();
            let secret = received(
                SpaceId::from_bytes([5; 16]),
                runtime.principal(),
                runtime.endpoint().now(),
            );
            secret_state::save_received(state.path(), &secret).unwrap();
            let context = context(state.path(), runtime);
            let call = BoundUses::default()
                .call(
                    &context,
                    &Unasked,
                    secret.policy.handle,
                    NAME,
                    Vec::new(),
                    None,
                    UseEffect::Internal,
                    None,
                    None,
                )
                .await;
            assert_eq!(call.err().unwrap().outcome(), refused, "{who:?}");
        }
    }

    /// Registers what it is asked to and remembers the cells it was told to destroy.
    #[derive(Default)]
    struct Registry(std::sync::Mutex<(Vec<rtk_secrets::CellId>, Vec<rtk_secrets::CellId>)>);
    impl UseGate for Registry {
        async fn ask(&self, call: GateCall) -> Result<GateAnswer> {
            let (made, ended) = &mut *self.0.lock().unwrap();
            Ok(match call {
                GateCall::RegisterCell { .. } => {
                    let cell = rtk_secrets::CellId([made.len() as u8; 16]);
                    made.push(cell);
                    GateAnswer::Cell {
                        cell,
                        attestation: cell.0.to_vec(),
                    }
                }
                GateCall::DestroyCell { cell } => {
                    ended.push(cell);
                    GateAnswer::Done
                }
                call => panic!("{call:?}"),
            })
        }
    }

    /// CI-1′, CI-2: an answer nobody certified never comes into the cell of the other uses, which
    /// is still the same one afterwards, and every cell ends with its owner.
    #[tokio::test]
    async fn an_uncertified_answer_gets_a_cell_of_its_own() {
        let state = rtk_testkit::private_tempdir().unwrap();
        let runtime = EndpointRuntime::open_as(state.path(), &EnrollAs::Agent)
            .await
            .unwrap();
        let now = runtime.endpoint().now();
        let context = context(state.path(), runtime);
        let (gate, uses) = (Registry::default(), BoundUses::default());
        let mut cells = Vec::new();
        for uncertified in [false, true, false, true] {
            let cell = uses.cell(&context, &gate, now, uncertified).await.unwrap();
            cells.push((cell.key.verifying_key().to_bytes(), cell.attestation));
        }
        assert_eq!(cells[0], cells[2], "certified answers share one");
        assert_ne!(cells[1], cells[0]);
        assert_ne!(cells[3], cells[0]);
        assert_ne!(cells[3], cells[1], "each uncertified one is apart");
        uses.finish(&gate).await;
        let (made, mut ended) = gate.0.into_inner().unwrap();
        ended.sort();
        assert_eq!(made.len(), 3);
        assert_eq!(ended, made);
    }

    /// Remembers the restorations it is told of, and gives no challenge for a feed.
    #[derive(Default)]
    struct Told(std::sync::Mutex<Vec<Timestamp>>);
    impl UseGate for Told {
        async fn ask(&self, call: GateCall) -> Result<GateAnswer> {
            Ok(match call {
                GateCall::EndpointRestored { at } => {
                    self.0.lock().unwrap().push(at);
                    GateAnswer::Done
                }
                GateCall::Feed { .. } => GateAnswer::Refused(Outcome::TargetUnavailable),
                call => panic!("{call:?}"),
            })
        }
    }

    /// The endpoint in `state`, once the one before it let go of its key store.
    async fn opened(state: &std::path::Path) -> EndpointRuntime {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match EndpointRuntime::open_as(state, &EnrollAs::Agent).await {
                Ok(runtime) => return runtime,
                Err(error) if std::time::Instant::now() > deadline => panic!("{error}"),
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(25)).await,
            }
        }
    }

    /// §4.6 step 2: a daemon whose database came back from a snapshot tells its custodian so, before
    /// the custodian takes in any feed, and so before it spends anything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restored_daemon_tells_its_custodian_before_it_carries_a_feed() {
        let state = rtk_testkit::private_tempdir().unwrap();
        let snapshot = tempfile::tempdir().unwrap();
        let copy = |from: &std::path::Path, to: &std::path::Path| {
            for name in ["endpoint.db", "endpoint.db-wal", "endpoint.db-shm"] {
                let _ = std::fs::remove_file(to.join(name));
                if from.join(name).exists() {
                    std::fs::copy(from.join(name), to.join(name)).unwrap();
                }
            }
        };
        let gate = Told::default();
        let carry = async |runtime: &EndpointRuntime| {
            let carried = crate::secret_reception::carry_feed(
                runtime,
                &gate,
                SpaceId::from_bytes([5; 16]),
                SecretHandleId::from_bytes([1; 16]),
                None,
            );
            assert_eq!(
                carried.await.unwrap_err().outcome(),
                Outcome::TargetUnavailable
            );
        };
        drop(opened(state.path()).await);
        // Its key store is free, so nothing writes to the database any more.
        drop(opened(state.path()).await);
        copy(state.path(), snapshot.path());
        let runtime = opened(state.path()).await;
        carry(&runtime).await;
        assert!(gate.0.lock().unwrap().is_empty(), "nothing was restored");
        runtime.ensure_solo().await.unwrap();
        drop(runtime);
        drop(opened(state.path()).await);
        copy(snapshot.path(), state.path());

        let runtime = opened(state.path()).await;
        assert_eq!(
            runtime.endpoint().startup_state(),
            rtk_sdk::StartupState::Restored
        );
        carry(&runtime).await;
        let found = runtime.endpoint().rejoin_state().await.unwrap().detected_at;
        assert_eq!(*gate.0.lock().unwrap(), [found.unwrap()]);
    }
}
