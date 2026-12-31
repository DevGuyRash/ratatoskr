//! `secret.relay{handle, to, uses?, narrowing?}` at the relayer's endpoint (PRD §7.11 "Relaying a
//! secret" and the S2 sequence). The endpoint establishes who the recipient is and what it
//! accepts, builds the narrowed policy, and carries the reservation of a sequenced budget; the
//! relaying custodian decides, moves the uses and seals. No value passes through here.
use super::*;
use crate::secret_state::Usable;
use rtk_custodian::protocol::{
    GateAnswer, GateCall, GateFacts, RelayCall, RelayNarrowing, ReserveProgress,
};
use rtk_proto::{RelayRequest, RelayTarget};
use rtk_sdk::SecretRecipient;
use rtk_secrets::policy::RelayPolicy;
use rtk_types::{PrincipalId, RequestId, Seq};

pub(super) const ACCEPTANCE: std::time::Duration = std::time::Duration::from_secs(30);

fn denied(reason: &'static str) -> Error {
    Error::refused(Outcome::PolicyDenied, reason)
}

fn check_target_evidence(apart: bool, target: &RelayTarget) -> Result<()> {
    if apart && matches!(target, RelayTarget::Role { .. }) {
        return Err(Error::absent(
            "This custodian cannot verify a role membership. Ask the giver to name the recipient explicitly in the relay policy, then relay to that principal.",
        ));
    }
    Ok(())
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
            if policy.relayable_to(to) {
                return Ok((*principal, to.clone()));
            }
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
    let requested = use_clauses(narrowing, None)?;
    // Only identical routes intersect. In particular, an HTTP origin
    // alone is not a match for a different method, path or placement.
    child.uses.retain(|clause| {
        requested.iter().any(|r| {
            r.form == clause.form && r.destination == clause.destination && r.twin == clause.twin
        })
    });
    if child.uses.is_empty() || (narrowing.high_value && !child.high_value) {
        return Err(denied("the narrowing cannot be represented"));
    }
    for clause in &mut child.uses {
        for named in requested.iter().filter(|r| {
            r.form == clause.form && r.destination == clause.destination && r.twin == clause.twin
        }) {
            for (name, also) in &named.parameters {
                let rule = clause
                    .parameters
                    .get_mut(name)
                    .ok_or_else(|| denied("unknown narrowed parameter"))?;
                *rule = rule
                    .intersection(also)
                    .ok_or_else(|| denied("the narrowing leaves a parameter no value"))?;
            }
            if named.charged && !clause.charged {
                clause.charged = true;
                clause.response_alphabet = named.response_alphabet;
            }
            clause.rate = match (clause.rate, named.rate) {
                (Some(a), Some(b)) if a.per == b.per => Some(Rate {
                    count: a.count.min(b.count),
                    per: a.per,
                }),
                (Some(_), Some(_)) => return Err(denied("incompatible rate windows")),
                (a, b) => a.or(b),
            };
        }
    }
    child.expires = child.expires.min(narrowing.expiry);
    child.require_charged |= narrowing.require_charged;
    child.require_attested |= narrowing.require_attested;
    child.q_l = match (child.q_l, narrowing.q_l) {
        (Some(parent), Some(also)) => Some(parent.min(also)),
        (parent, also) => parent.or(also),
    };
    if !matches!(
        (child.reveal, narrowing.reveal),
        (
            Reveal::Controller,
            rtk_api::dto::SecretRevealPolicy::Controller
        ) | (
            Reveal::HumanRecipient,
            rtk_api::dto::SecretRevealPolicy::HumanRecipient
        )
    ) {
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
            approvers: relay.approvers,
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
        use rtk_api::dto::SecretBudgetInput;
        let ceiling = match &narrowing.budget {
            SecretBudgetInput::Carry { .. } => return Err(denied("only rotation carries a count")),
            SecretBudgetInput::None {} => None,
            SecretBudgetInput::Sequenced { uses } => Some(*uses),
            SecretBudgetInput::Partitioned { uses, slices } => {
                let slice = slices
                    .iter()
                    .find(|s| s.recipient == recipient.principal)
                    .ok_or_else(|| denied("no slice for the relay recipient"))?;
                Some((*uses).min(slice.size))
            }
        };
        if ceiling.is_some_and(|cap| input.uses.is_none_or(|n| u64::from(n) > cap)) {
            return Err(denied("transfer exceeds the narrowing"));
        }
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
            bundle.policy.needed_grant(clause).is_none()
                || bundle.grants.iter().any(|grant| {
                    grant.statement.recipient == recipient.principal
                        && grant.statement.use_name == clause.name
                })
        });
        if child.uses.is_empty() {
            return Err(Error::refused(
                Outcome::CeremonyRequired,
                "the creator's controllers granted this recipient no use",
            ));
        }
    }
    child.budget = match (parent.budget.mode, input.uses) {
        (BudgetMode::None, None) => BudgetPolicy {
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
            carry: None,
            grown: None,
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
            grown: None,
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

/// What a wait may have changed for one relay: this device's right, the secret's standing and the
/// recipient's yes. It is asked after each one, right before uses are reserved or the value is
/// sealed.
struct Allowed<'a> {
    agreed: recipients::Agreed,
    endpoint: &'a rtk_sdk::Endpoint,
    gift: rtk_sdk::SecretGift,
}
impl Allowed<'_> {
    async fn still(&self) -> Result<rtk_sdk::SecretGateState> {
        self.agreed.stands(self.endpoint).await?;
        let state = self
            .endpoint
            .secret_gate_state(self.gift.space, "secret:share".into())
            .await
            .map_err(domain)?;
        state.require().map_err(domain)?;
        self.endpoint
            .require_secret_standing(self.gift)
            .await
            .map_err(domain)?;
        Ok(state)
    }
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
    async fn reserve(
        &self,
        client: &rtk_sdk::BrokerClient,
        call: &RelayCall,
        allowed: &Allowed<'_>,
    ) -> Result<()> {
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
            allowed.still().await?;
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
    let endpoint = context.endpoint()?;
    let peer = peer(&context)?;
    check_target_evidence(peer.stands_apart(), &input.to)?;
    let (me, sdk) = (endpoint.principal(), endpoint.endpoint());
    // One relay of a secret at a time, across the calls that build and send it.
    let _write = crate::secret_state::lock(input.handle).await;
    let held = Usable::load(&context.state_dir, input.handle, me, sdk).await?;
    let client = endpoint.sequencer().await?;
    let intent =
        rtk_proto::tagged_digest("ratatoskr.secret.relay-input", &input).map_err(domain)?;
    match peer
        .gate(GateCall::RelayCopy {
            principal: me,
            lookup: rtk_custodian::protocol::RelayLookup::Request(input.request_id),
        })
        .await?
    {
        GateAnswer::RelayCopy(Some(copy)) => {
            if copy.intent != intent {
                return Err(denied("relay request changed"));
            }
            let id = rtk_sdk::secret_driver::queue_copy(sdk, held.space, &copy)
                .await
                .map_err(domain)?
                .ok_or_else(|| denied("relay ended"))?;
            client.wait_accepted(id, ACCEPTANCE).await.map_err(domain)?;
            let message = sdk.sent_ref(id).await.map_err(domain)?;
            if sdk.relay_refused(message).await.map_err(domain)? {
                return Err(denied(
                    "the recipient refused this relay. Transferred uses remain spent because the recipient may still have a usable copy",
                ));
            }
            return crate::api::completed(OperationId::SecretRelay, view(None, &copy.handle)?);
        }
        GateAnswer::RelayCopy(None) => {}
        GateAnswer::Refused(outcome) => return Err(Error::refused(outcome, "relay retry")),
        _ => return Err(Error::malformed("relay retry")),
    }
    client
        .refresh_secret_authority(held.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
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
    let authority = payload
        .authority
        .clone()
        .ok_or_else(|| Error::malformed("secret policy authority"))?;
    let (principal, permitted) = target(&endpoint, &held.policy, &input.to).await?;
    check_target_evidence(peer.stands_apart(), &permitted)?;
    if held.space != held.gift.space {
        return Err(Error::absent(
            "A carried copy cannot certify a relay in the original space. Ask the giver to seal directly to the next recipient.",
        ));
    }
    if principal == me
        || principal == held.policy.creator
        || held
            .policy
            .recipients
            .iter()
            .any(|r| r.principal == principal)
        || authority.statement.onward.is_none()
    {
        return Err(denied("secret relay target"));
    }
    peer.checks_named_keys()?;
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
    crate::secret_reception::carry_feed(&endpoint, peer, input.handle, None).await?;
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
    // Before the recipient is asked: its yes holds for this one relay only as long as it stands.
    let approvers = held.policy.relay.as_ref().map(|relay| &relay.approvers);
    let approved_by = match approvers {
        Some(approvers) if !approvers.is_empty() => {
            let ask = rtk_sdk::SecretRelayAsk {
                handle: input.handle,
                generation: held.policy.generation,
                relayer: me,
                to: principal,
                device: recipient.device,
                uses: input.uses.map(u64::from),
                expires: child.expires,
                approvers: approvers.clone(),
                relay: intent,
                request: input.request_id,
            };
            match sdk
                .secret_relay_approval(&client, held.space, ask, ACCEPTANCE)
                .await
                .map_err(domain)?
            {
                rtk_sdk::SecretApproval::Approved(by) => Some(by),
                rtk_sdk::SecretApproval::Asked => {
                    return Err(denied(
                        "whoever the secret's policy names has to approve this relay and was asked. Repeat the same request once they have",
                    ));
                }
            }
        }
        _ => None,
    };
    let burn = sdk
        .secret_burn(held.space, child.expires)
        .await
        .map_err(domain)?;
    let (evidence, agreed) = recipients::relay_evidence(
        &endpoint,
        peer,
        &client,
        &child,
        recipient,
        input.request_id,
        authority,
    )
    .await?;
    client
        .refresh_secret_authority(held.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    let allowed = Allowed {
        agreed,
        endpoint: sdk,
        gift: held.gift,
    };
    let state = allowed.still().await?;
    let info = sdk.space_info(held.space).await.map_err(domain)?;
    let holder = sdk.device_key().to_bytes();
    let mut call = RelayCall {
        intent,
        approved_by,
        after: info.cursor,
        evidence,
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
            sdk.security_bounds()
                .await
                .map_err(domain)?
                .longest_token(true),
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
            confirmed: None,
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
        .reserve(&client, &call, &allowed)
        .await?;
        rtk_env::failpoints::rendezvous("secret.relay.reserved").await;
        let ended = endpoint.revoked_among(held.sources.clone()).await?;
        call.facts.revoked.extend(ended);
    }
    let state = allowed.still().await?;
    call.facts.revocation_as_of = state.revocation_as_of;
    call.facts.revoked.extend(state.revoked);
    let (relayed, ledger) = match peer.gate(GateCall::Relay(Box::new(call))).await? {
        GateAnswer::Relayed { child, ledger, .. } => (child, ledger),
        GateAnswer::Refused(outcome) => {
            return Err(Error::refused(outcome, "relaying custodian"));
        }
        _ => return Err(Error::malformed("relaying custodian reply")),
    };
    // The uses are gone from this custodian: the message that carries them is durable first.
    let handle = relayed.handle.clone();
    let mut compose = rtk_sdk::Compose::new(
        held.space,
        info.main_thread,
        rtk_proto::Payload::Secret(*relayed),
    );
    compose.burn = Some(burn);
    let outbox = sdk
        .send_idempotent(compose, input.request_id, intent)
        .await
        .map_err(domain)?;
    post_ledger(sdk, &client, held.space, &ledger).await?;
    client
        .wait_accepted(outbox, ACCEPTANCE)
        .await
        .map_err(domain)?;
    crate::api::completed(OperationId::SecretRelay, view(None, &handle)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_installed_service_requires_a_named_permission_before_offering() {
        let role = RelayTarget::Role {
            space: rtk_types::SpaceId::from_bytes([1; 16]),
            role: "operator".into(),
        };
        let error = check_target_evidence(true, &role).unwrap_err();
        assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
        assert!(error.reason().unwrap().contains("name"));
        check_target_evidence(false, &role).unwrap();
        check_target_evidence(
            true,
            &RelayTarget::Principal(PrincipalId::from_bytes([2; 16])),
        )
        .unwrap();
    }
}
