//! `secret.relay{handle, to, uses?, narrowing?}` at the relayer's endpoint (PRD §7.11 "Relaying a
//! secret" and the S2 sequence). The endpoint establishes who the recipient is and what it
//! accepts, builds the narrowed policy, and carries the reservation of a sequenced budget; the
//! relaying custodian decides, moves the uses and seals. No value passes through here.
//!
//! Closed in this version ([`crate::secret_sharing::onward`]): a recipient judges by the creator's
//! own message whether a secret still stands, and takes in no relayed one.
use super::*;
use crate::secret_state::Usable;
use rtk_custodian::protocol::{
    GateAnswer, GateCall, GateFacts, RelayCall, RelayNarrowing, ReserveProgress,
};
use rtk_proto::{RelayRequest, RelayTarget};
use rtk_sdk::SecretRecipient;
use rtk_secrets::policy::RelayPolicy;
use rtk_types::{PrincipalId, RequestId, Seq};

const ACCEPTANCE: std::time::Duration = std::time::Duration::from_secs(30);

fn denied(reason: &'static str) -> Error {
    Error::refused(Outcome::PolicyDenied, reason)
}

/// The recipient, and the policy's target that permits it: a named principal by name or by a role
/// it holds now; a role alone names its one holder besides the relayer.
async fn target(
    endpoint: &crate::endpoint::EndpointRuntime,
    policy: &UsePolicy,
    to: &RelayTarget,
) -> Result<(PrincipalId, RelayTarget)> {
    let holders = async |target: &RelayTarget| match target {
        RelayTarget::Role { space, role } => endpoint
            .endpoint()
            .role_members(*space, role.clone())
            .await
            .map_err(domain),
        RelayTarget::Principal(principal) => Ok([*principal].into()),
    };
    let me = endpoint.principal();
    match to {
        // The creator has the secret, and a policy's own recipients hold their shares.
        RelayTarget::Principal(principal)
            if *principal == me
                || *principal == policy.creator
                || policy.recipients.iter().any(|r| r.principal == *principal) =>
        {
            return Err(denied("secret relay target"));
        }
        RelayTarget::Principal(principal) => {
            for permitted in policy.relay.iter().flat_map(|relay| &relay.targets) {
                if policy.relayable_to(permitted) && holders(permitted).await?.contains(principal) {
                    return Ok((*principal, permitted.clone()));
                }
            }
        }
        RelayTarget::Role { .. } if policy.relayable_to(to) => {
            let mut others = holders(to).await?;
            others.remove(&me);
            let [principal] = others.into_iter().collect::<Vec<_>>()[..] else {
                return Err(denied("name one holder of the role to relay to"));
            };
            return Ok((principal, to.clone()));
        }
        RelayTarget::Role { .. } => {}
    }
    Err(denied("secret relay policy"))
}

/// Keep of `child` what `narrowing` also allows (§7.11: "the original policy intersected with any
/// narrowing the relayer adds").
fn narrow(child: &mut UsePolicy, narrowing: &rtk_api::dto::SecretPolicyInput) -> Result<()> {
    use rtk_api::dto::SecretDestination;
    let bound = narrowing
        .bound_uses
        .iter()
        .map(bound_clause)
        .collect::<Result<Vec<_>>>()?;
    let veiled = narrowing
        .veiled_uses
        .iter()
        .enumerate()
        .map(|(index, input)| veiled_clause(index, input))
        .collect::<Result<Vec<_>>>()?;
    child.uses.retain(|clause| match &clause.form {
        UseForm::Bound { .. } => bound.iter().any(|named| named.name == clause.name),
        UseForm::Contained { .. } => narrowing.contained_uses.iter().any(|input| {
            matches!((&clause.destination, &input.destination),
                (Destination::Origin { origin, .. }, SecretDestination::Origin { origin: named, .. })
                    if origin == named)
        }),
        UseForm::Veiled { .. } | UseForm::VeiledAt { .. } => veiled
            .iter()
            .any(|named| named.form == clause.form && named.destination == clause.destination),
    });
    if child.uses.is_empty() {
        return Err(denied("the narrowing leaves no use"));
    }
    for named in bound {
        let clause = child
            .uses
            .iter_mut()
            .find(|clause| clause.name == named.name)
            .ok_or_else(|| denied("the narrowing names a use the policy does not allow"))?;
        for (name, rule) in &mut clause.parameters {
            if let Some(also) = named.parameters.get(name) {
                *rule = rule
                    .intersection(also)
                    .ok_or_else(|| denied("the narrowing leaves a parameter no value"))?;
            }
        }
        clause.charged |= named.charged;
        clause.rate = named.rate.or(clause.rate);
    }
    child.expires = child.expires.min(narrowing.expiry);
    child.require_charged |= narrowing.require_charged;
    child.require_attested |= narrowing.require_attested;
    child.q_l = match (child.q_l, narrowing.q_l) {
        (Some(parent), Some(also)) => Some(parent.min(also)),
        (parent, also) => parent.or(also),
    };
    if matches!(narrowing.reveal, rtk_api::dto::SecretRevealPolicy::Never) {
        child.reveal = Reveal::Never;
    }
    child.relay = child.relay.take().and_then(|relay| {
        let targets: Vec<_> = relay
            .targets
            .into_iter()
            .filter(|target| narrowing.relay_to.contains(target))
            .collect();
        (!targets.is_empty()).then_some(RelayPolicy {
            targets,
            maximum_depth: relay.maximum_depth.min(narrowing.max_relay_depth),
        })
    });
    Ok(())
}

/// The recipient's policy: the relayer's, one hop deeper, for this recipient alone and with the
/// transferred uses. The custodian checks that it is no wider than the relayer's. A pass-through
/// use goes on only to an agent the creator's controllers granted it to (§25 D4).
fn child(
    held: &Usable,
    recipient: &SecretRecipient,
    input: &rtk_api::dto::RelayInput,
) -> Result<UsePolicy> {
    let parent = &held.policy;
    let mut child = parent.clone();
    child.depth = parent.depth.saturating_add(1);
    child.recipients = vec![Recipient {
        device: Some(recipient.device),
        principal: recipient.principal,
        agent: recipient.agent,
        custodian: recipient.custodian_key.into(),
    }];
    if let Some(narrowing) = &input.narrowing {
        narrow(&mut child, narrowing)?;
    }
    // A policy at its last hop names nobody further.
    child.relay = child
        .relay
        .filter(|relay| child.depth < relay.maximum_depth);
    if recipient.agent {
        let payload = held
            .payload
            .as_ref()
            .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "secret activation"))?;
        let bundle = rtk_custodian::PolicyBundle::decode(&payload.policy).map_err(domain)?;
        child.uses.retain(|clause| {
            clause.class != UseClass::Mediated(MraClass::Mra4)
                || bundle.grants.iter().any(|grant| {
                    grant.statement.recipient == recipient.principal
                        && grant.statement.use_name == clause.name
                })
        });
        if child.uses.is_empty() {
            return Err(Error::refused(
                Outcome::CeremonyRequired,
                "the creator's controllers granted this recipient no pass-through use",
            ));
        }
    }
    child.budget = match (parent.budget.mode, input.uses) {
        (BudgetMode::None, None) => BudgetPolicy {
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
            carry: None,
        },
        (BudgetMode::None, Some(_)) => {
            return Err(denied("an uncounted secret has no uses to transfer"));
        }
        (_, None | Some(0)) => {
            return Err(denied(
                "a relay of a counted secret names how many uses move",
            ));
        }
        (_, Some(uses)) => BudgetPolicy {
            mode: BudgetMode::Partitioned,
            count: Some(u64::from(uses)),
            slices: vec![SliceGrant {
                id: slice(parent.handle, recipient.principal, input.request_id)?,
                custodian: recipient.custodian_key.into(),
                size: u64::from(uses),
            }],
            carry: None,
        },
    };
    Ok(child)
}

/// The child's slice, named by the request: the same request again names the same slice, which a
/// custodian transfers once.
fn slice(handle: SecretHandleId, to: PrincipalId, request: RequestId) -> Result<SliceId> {
    let digest = rtk_proto::tagged_digest("ratatoskr.secret.relayed-slice", &(handle, to, request))
        .map_err(domain)?;
    Ok(SliceId(
        digest[..16]
            .try_into()
            .map_err(|_| Error::malformed("relayed slice"))?,
    ))
}

/// The relaying custodian's view of the creating space, for one relay's reservation.
struct Register<'a> {
    peer: &'a crate::custody::CustodianPeer,
    endpoint: &'a rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    handle: SecretHandleId,
    child: [u8; 32],
}
impl Register<'_> {
    /// Have the custodian verify the space through `terminal`.
    async fn replay(&self, terminal: Seq) -> Result<ReserveProgress> {
        let mut progress = self.apply(terminal, Vec::new()).await?;
        while progress.through < terminal {
            let items =
                crate::secret_register::page(self.endpoint, self.space, progress.through, terminal)
                    .await?;
            let next = self.apply(terminal, items).await?;
            if next.through <= progress.through {
                return Err(Error::refused(
                    Outcome::SecretBudgetUnreachable,
                    "the spend-register proof did not progress",
                ));
            }
            progress = next;
        }
        Ok(progress)
    }
    async fn apply(
        &self,
        terminal: Seq,
        items: Vec<rtk_custodian::protocol::ReserveProofItem>,
    ) -> Result<ReserveProgress> {
        match self
            .peer
            .gate(GateCall::ReplayRelay {
                handle: self.handle,
                child: self.child,
                terminal,
                items,
            })
            .await?
        {
            GateAnswer::ReserveProgress(progress) => Ok(progress),
            GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "spend-register proof")),
            _ => Err(Error::malformed("spend-register proof")),
        }
    }
    /// Win the transferred uses before the custodian relays them (§7.11 `sequenced`, "Relay").
    async fn reserve(&self, client: &rtk_sdk::BrokerClient, call: &RelayCall) -> Result<()> {
        for _ in 0..crate::secret_register::ROUNDS {
            let held = self
                .endpoint
                .space_position(self.space)
                .await
                .map_err(domain)?
                .cursor;
            self.replay(held).await?;
            let proposal = match self
                .peer
                .gate(GateCall::ReserveRelay(Box::new(call.clone())))
                .await?
            {
                GateAnswer::Done => return Ok(()),
                GateAnswer::ReserveProposal(proposal) => proposal,
                GateAnswer::Refused(outcome) => {
                    return Err(Error::refused(outcome, "relaying custodian"));
                }
                _ => return Err(Error::malformed("spend-register reservation")),
            };
            let sequenced =
                crate::secret_register::publish(self.endpoint, client, self.space, &proposal)
                    .await?;
            if self.replay(sequenced).await?.winner.is_some() {
                return Ok(());
            }
        }
        Err(Error::refused(
            Outcome::SecretBudgetUnreachable,
            "spend-register contention",
        ))
    }
}

pub(super) async fn relay(
    input: rtk_api::dto::RelayInput,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    crate::secret_sharing::onward()?;
    let endpoint = context.endpoint()?;
    let (me, sdk) = (endpoint.principal(), endpoint.endpoint());
    // One relay of a secret at a time, across the calls that build and send it.
    let _write = crate::secret_state::lock(input.handle).await;
    let held = Usable::load(&context.state_dir, input.handle, me, sdk).await?;
    let client = endpoint.sequencer().await?;
    client.refresh_authority().await.map_err(domain)?;
    let state = sdk
        .secret_gate_state(held.space, "secret:share".into())
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret:share"))?;
    state
        .require()
        .map_err(|error| Error::refused(error.outcome(), "secret:share"))?;
    sdk.require_secret_standing(held.gift)
        .await
        .map_err(|error| Error::refused(error.outcome(), "the secret's standing"))?;
    if sdk.now() >= held.policy.expires {
        return Err(Error::refused(
            Outcome::SecretUseDenied { reason: None },
            "secret relay is expired",
        ));
    }
    let Some(payload) = held.payload.clone() else {
        return crate::api::reported(
            OperationId::SecretRelay,
            Outcome::CeremonyRequired,
            held.proposal,
            Some("secret import activation"),
        );
    };
    let nonce = payload
        .authority
        .as_ref()
        .map(|authority| authority.statement.nonce)
        .ok_or_else(|| Error::malformed("secret policy authority"))?;
    let (principal, permitted) = target(&endpoint, &held.policy, &input.to).await?;
    let peer = peer(&context)?;
    peer.releases_to_named_keys()?;
    // The recipient's custodian, class and consent, all before anything is sealed or moved.
    let [recipient] = &recipients::custodians(
        &endpoint,
        held.space,
        &[principal],
        &Default::default(),
    )
    .await?[..] else {
        return Err(Error::malformed("secret relay recipient"));
    };
    let child = child(&held, recipient, &input)?;
    child.validate(sdk.now()).map_err(domain)?;
    // A creator's endpoint hands its own secret over here where no use did yet. For one the
    // custodian holds already this changes nothing.
    match peer
        .gate(GateCall::Accept {
            payload,
            facts: held.facts.clone(),
        })
        .await?
    {
        GateAnswer::Accepted(_) => {}
        GateAnswer::Refused(outcome) => {
            return Err(Error::refused(outcome, "relaying custodian"));
        }
        _ => return Err(Error::malformed("relaying custodian reply")),
    }
    crate::secret_reception::carry_feed(&endpoint, peer, input.handle).await?;
    // Asked last: a yes holds the recipient to this one relay for as long as it stands, so one
    // that its own custodian would refuse for want of uses does not ask.
    if held.policy.budget.mode == BudgetMode::Partitioned {
        let left = match peer
            .gate(GateCall::Explain {
                handle: input.handle,
            })
            .await?
        {
            GateAnswer::Explained(explained) => explained.handle.budget_remaining(),
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "relaying custodian"));
            }
            _ => return Err(Error::malformed("relaying custodian reply")),
        };
        if left.is_some_and(|left| u64::from(input.uses.unwrap_or(0)) > left) {
            return Err(Error::refused(
                Outcome::SecretBudgetExhausted,
                "more uses than are left here",
            ));
        }
    }
    recipients::admit(
        &client,
        held.space,
        &child,
        nonce,
        std::slice::from_ref(recipient),
    )
    .await?;
    let holder = sdk.device_key().to_bytes();
    let call = RelayCall {
        request: RelayRequest {
            handle: input.handle,
            to: permitted.clone(),
            recipient: CustodianRecipient {
                principal,
                device: recipient.device,
                custodian_key: recipient.custodian_key,
            },
            uses: input.uses,
            narrowing: rtk_codec::to_vec(&RelayNarrowing {
                child: child.clone(),
            })
            .map_err(domain)?,
            request_id: input.request_id,
        },
        caller: me,
        token: held.credential(
            endpoint.policy_keys(true).await?.as_ref(),
            me,
            holder,
            sdk.now(),
        )?,
        holder,
        facts: GateFacts {
            model_reservation: None,
            caller_is_agent: state.caller_is_agent,
            enforcement: context.classes.enforcement,
            authority_allowed: state.authority_allowed,
            approvals_satisfied: state.approvals_satisfied,
            andon_clear: state.andon_clear,
            revoked: [
                state.revoked,
                endpoint.revoked_among(held.sources.clone()).await?,
            ]
            .concat(),
            revocation_as_of: state.revocation_as_of,
            grant: None,
        },
        consent: true,
        role_membership_verified: matches!(permitted, RelayTarget::Role { .. }),
        recipient_custody: recipient.class,
        recipient_attested: false,
        recipient_enforcement: recipient.enforcement,
        recipient_is_agent: recipient.agent,
    };
    if held.policy.budget.mode == BudgetMode::Sequenced {
        Register {
            peer,
            endpoint: sdk,
            space: held.space,
            handle: input.handle,
            child: child.digest().map_err(domain)?,
        }
        .reserve(&client, &call)
        .await?;
    }
    let (relayed, ledger) = match peer.gate(GateCall::Relay(Box::new(call))).await? {
        GateAnswer::Relayed { child, ledger, .. } => (child, ledger),
        GateAnswer::Refused(outcome) => {
            return Err(Error::refused(outcome, "relaying custodian"));
        }
        _ => return Err(Error::malformed("relaying custodian reply")),
    };
    // The uses are gone from this custodian: the message that carries them is durable first.
    let info = sdk.space_info(held.space).await.map_err(domain)?;
    let handle = relayed.handle.clone();
    let outbox = sdk
        .send(rtk_sdk::Compose::new(
            held.space,
            info.main_thread,
            rtk_proto::Payload::Secret(relayed),
        ))
        .await
        .map_err(domain)?;
    post_ledger(sdk, &client, held.space, &ledger).await?;
    client
        .wait_accepted(outbox, ACCEPTANCE)
        .await
        .map_err(domain)?;
    crate::api::completed(OperationId::SecretRelay, view(&context.state_dir, &handle)?)
}
