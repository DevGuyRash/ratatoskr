//! Shared endpoint and gateway custody decisions (PRD §7.11, §12.9, §17.4).
use crate::{Endpoint, Result, SdkError, SecretGift};
use rtk_custodian::{
    PolicyBundle,
    protocol::{AcceptFacts, CustodianIdentity, DeviceActivation, GrantFacts},
};
use rtk_types::{HasOutcome, MessageRef, Outcome, PrincipalId};

fn domain(error: impl HasOutcome) -> SdkError {
    error.outcome().into()
}

/// Authenticated policy and sealed envelope. Only the custodian can open the value.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Delivery {
    pub sources: Vec<(PrincipalId, Option<rtk_types::DeviceId>)>,
    pub gift: SecretGift,
    pub policy: rtk_secrets::policy::UsePolicy,
    pub payload: rtk_proto::SecretPayload,
    pub facts: AcceptFacts,
    pub grants: Vec<GrantFacts>,
}

impl Delivery {
    /// The space it is used in: the one it was carried into, where it came from outside, whose own
    /// name here is only an alias, and the one it was made in otherwise.
    pub fn space(&self) -> rtk_types::SpaceId {
        self.facts.space
    }
}

pub async fn verify(
    sdk: &Endpoint,
    identity: CustodianIdentity,
    given: SecretGift,
    message: MessageRef,
    source: Option<&crate::KtSource>,
) -> Result<Delivery> {
    // One sealed before this custodian rotated its key is still its own (§4.5).

    let mut own = vec![identity.custodian_key];
    own.extend(identity.earlier);
    let mut found = Err(Outcome::NotVisible.into());
    for key in &own {
        found = sdk.secret_for_custodian(message, *key).await;
        if !matches!(&found, Err(error) if error.outcome() == Outcome::NotVisible) {
            break;
        }
    }
    let mut verified = found?;
    let repair = verified.repair.take();
    let sender = verified.sender();
    let payload = verified.into_payload();
    let bundle = PolicyBundle::decode(&payload.policy).map_err(domain)?;
    let policy = bundle.policy.clone();

    let authority = payload
        .authority
        .as_ref()
        .ok_or(SdkError::Outcome(Outcome::SignatureInvalid))?;
    let stated = &authority.statement;
    // The policy's own expiry counts, whatever the handle shows.
    let gift = SecretGift::new(stated, policy.expires).map_err(domain)?;
    if gift.handle != policy.handle
        || gift.creator != policy.creator
        || gift.generation != policy.generation
        || bundle.root.is_some() == bundle.relays.is_empty()
        || (!bundle.relays.is_empty() && (stated.onward.is_none() || message.space != gift.space))
        || gift
            != (SecretGift {
                expires: policy.expires,
                ..given
            })
    {
        return Err(SdkError::Outcome(Outcome::SignatureInvalid));
    }
    if !names_only(
        &policy.recipients,
        &own,
        sdk.identity().await?.certificate.statement.principal,
    ) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    if payload.handle.uses().len() != policy.uses.len()
        || payload.handle.uses().iter().any(|shown| {
            !policy
                .uses
                .iter()
                .any(|clause| clause.name == shown.name && clause.class == shown.class)
        })
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    sdk.check_secret_authority(authority, source).await?;
    if bundle.relays.is_empty()
        && !sdk.original_secret_message(message).await?
        && (!stated
            .onward
            .as_ref()
            .is_some_and(|ids| ids.contains(&sdk.device()))
            || !policy.relayable_to(&rtk_proto::RelayTarget::Principal(
                sdk.identity().await?.certificate.statement.principal,
            )))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let uses = policy
        .uses
        .iter()
        .map(|clause| (clause.name.clone(), clause.class))
        .collect();
    sdk.secret_consented(message, uses).await?;
    // Fellow recipients sign the reservations of a sequenced budget.
    let mut relay_signers = Vec::new();
    if let Some(delivery) = &bundle.pair {
        let key = delivery.proof.statement.source;
        let signer = sdk
            .custodian_statement_key(gift.creator, key, source)
            .await?;
        delivery
            .proof
            .verify(&signer)
            .map_err(|_| SdkError::Outcome(Outcome::SignatureInvalid))?;
        relay_signers.push((key, signer));
    }
    let mut sources = vec![(gift.creator, Some(gift.device))];
    if let Some(root) = &bundle.root {
        let mut parent = root;
        let mut after = gift.after;
        for transfer in &bundle.relays {
            let cert = &transfer.statement;
            let invalid = || SdkError::Outcome(Outcome::SignatureInvalid);
            let from = parent
                .recipients
                .iter()
                .find(|r| r.custodian == cert.source)
                .ok_or_else(invalid)?;
            let device = from.device.ok_or_else(invalid)?;
            if cert.after < after
                || cert.after >= message.seq
                || !sdk
                    .secret_relayer_stayed(gift.space, from.principal, device, cert.after)
                    .await?
            {
                return Err(invalid());
            }
            let key = rtk_crypto::X25519Public::from_bytes(from.custodian.0);
            let signer = sdk
                .custodian_statement_key(from.principal, key, source)
                .await?;
            transfer.verify(&signer).map_err(|_| invalid())?;
            relay_signers.push((key, signer));
            sources.push((from.principal, Some(device)));
            parent = &cert.child;
            after = cert.after;
        }
        if parent != &policy || sources.last().and_then(|p| p.1) != Some(sender) {
            return Err(SdkError::Outcome(Outcome::SignatureInvalid));
        }
        if !sdk.revoked_among(sources.clone(), source).await?.is_empty() {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
    }
    if policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced {
        if message.space != gift.space {
            return Err(Outcome::SecretBudgetUnreachable.into());
        }
        for named in &policy.recipients {
            let named_key = rtk_crypto::X25519Public::from_bytes(named.custodian.0);
            if own.contains(&named_key) {
                continue;
            }
            let signer = sdk
                .custodian_statement_key(named.principal, named_key, source)
                .await?;
            relay_signers.push((named_key, signer));
        }
    }
    let (activation, grants) = confirmed(sdk, &bundle, source).await?;
    let carried = policy.carry_key.is_some();
    let local = if carried {
        if message.space == gift.space || sdk.secret_local_space(gift).await? != message.space {
            return Err(Outcome::PolicyDenied.into());
        }
        message.space
    } else {
        if message.space != gift.space
            && !sdk
                .run(move |ctx| {
                    Ok(crate::space::find(ctx.tx, gift.space)?
                        .is_some_and(|record| record.is_followed()))
                })
                .await?
        {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        gift.space
    };
    let facts = AcceptFacts {
        repair: if carried { repair } else { None },
        standing: if carried {
            Some(Box::new(sdk.carried_proof(gift).await?))
        } else {
            None
        },
        creator_root: rtk_policy::CapabilityRoot::from_bytes(stated.root),
        space: local,
        sequencer: Some(sdk.sequencer_key(local).await.map_err(domain)?),
        origin: stated.origin,
        relay_signers,
        activation,
        recipient_root: None,
        held_before: false,
    };
    Ok(Delivery {
        sources,
        gift,
        policy,
        payload,
        facts,
        grants,
    })
}

/// Whether the policy gives the secret to the custodian that holds the keys `own`, and as the
/// custodian of `me` alone (§7.6, §7.11). The custodian finds its row by its key, so a creator that
/// put somebody else's name beside that key would have it take in what is not this principal's.
fn names_only(
    recipients: &[rtk_secrets::policy::Recipient],
    own: &[rtk_crypto::X25519Public],
    me: PrincipalId,
) -> bool {
    let mut rows = recipients
        .iter()
        .filter(|named| own.contains(&rtk_crypto::X25519Public::from_bytes(named.custodian.0)))
        .peekable();
    rows.peek().is_some() && rows.all(|named| named.principal == me)
}

/// The creator's activation and its use grants to this principal, where the message
/// carries them and the creator's identity bears them out (§25 D3/D4, §20.1). A grant without that
/// evidence is none: the use it names then asks for one.
async fn confirmed(
    endpoint: &Endpoint,
    bundle: &PolicyBundle,
    source: Option<&crate::KtSource>,
) -> Result<(Option<DeviceActivation>, Vec<GrantFacts>)> {
    let Some(confirmation) = &bundle.activation else {
        return Ok((None, Vec::new()));
    };
    let root = bundle.root.as_ref().unwrap_or(&bundle.policy);
    let (device_key, entry) = endpoint
        .check_creator_ceremony(root.creator, confirmation, source)
        .await?;
    let controllers = entry
        .controller_set
        .as_ref()
        .ok_or(SdkError::Outcome(Outcome::CeremonyRequired))?;
    let confirmed = &confirmation.statement;
    let touched = matches!(
        confirmed.channel,
        rtk_proto::CeremonyChannel::HardwareAuthenticator(_)
    );
    let activation = DeviceActivation {
        confirmation: confirmation.clone(),
        device_key,
    };
    if confirmation.statement.rendered
        != rtk_custodian::ingest::activation_grant_digest(root, &bundle.grants)
    {
        return Ok((Some(activation), Vec::new()));
    }
    let me = endpoint.identity().await?.certificate.statement.principal;
    let mut granted: Vec<GrantFacts> = Vec::new();
    for clause in &bundle.policy.uses {
        let mut signers = std::collections::BTreeSet::new();
        let mut first = None;
        let Some(kind) = root.needed_grant(clause) else {
            continue;
        };
        for grant in bundle.grants.iter().filter(|grant| {
            let statement = &grant.statement;
            statement.kind == kind
                && statement.acknowledgment == kind.acknowledgment()
                && statement.creator == root.creator
                && statement.handle == root.handle
                && statement.generation == root.generation
                && statement.expires == root.expires
                && statement.recipient == me
                && statement.use_name == clause.name
                && statement.destination == clause.destination
        }) {
            if !grant.covers(root) {
                continue;
            }
            let Some(key) = controllers
                .keys()
                .iter()
                .find(|key| grant.verify(key).is_ok())
            else {
                continue;
            };
            let id = key.id().map_err(domain)?;
            if matches!(key, rtk_proto::KeyMaterial::Passkey { .. })
                && (!touched
                    || entry
                        .touch_controller(confirmed.device, id, endpoint.now())
                        .is_none())
            {
                continue;
            }
            signers.insert(id);
            first.get_or_insert((grant, key));
        }
        if let Some((grant, key)) = first
            && signers.len() >= usize::from(controllers.use_threshold())
        {
            granted.push(grant_facts(grant, key, true, touched));
        }
    }
    Ok((Some(activation), granted))
}

/// The controller and channel checked for a grant. A security key on a host
/// with a separated session earns CC-2, never the CC-1 of a separate device.
pub fn grant_facts(
    grant: &rtk_secrets::policy::SignedGrant,
    key: &rtk_proto::KeyMaterial,
    separated: bool,
    touched: bool,
) -> GrantFacts {
    use rtk_types::ControllerSeparation;
    let (key, passkey) = match key {
        rtk_proto::KeyMaterial::Ed25519(key) => (Some(*key), None),
        key => (None, Some(Box::new(key.clone()))),
    };
    GrantFacts {
        grant: grant.clone(),
        key,
        passkey,
        human: separated,
        separation: if !separated {
            ControllerSeparation::Cc3
        } else if touched {
            ControllerSeparation::Cc2
        } else {
            ControllerSeparation::Cc1
        },
        user_verified: separated,
        ceremony_completed: separated,
    }
}

/// Whether an acceptance that ended so says nothing of the secret: evidence, a declaration or a
/// peer that is not there now may be there at the next round, and so may this device's disk.
pub fn waits(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::PolicyInputStale
            | Outcome::SeparationRequired
            | Outcome::TargetUnavailable
            | Outcome::TimedOut
            | Outcome::Overloaded
            | Outcome::Failed
            | Outcome::JournalUnavailable
            | Outcome::Fenced
            | Outcome::OutcomeUnknown { .. }
    )
}

/// The authenticated use channel shared by gateway custody and the endpoint gate.
pub trait Gate: Sync {
    fn ask(
        &self,
        call: rtk_custodian::protocol::GateCall,
    ) -> impl std::future::Future<Output = Result<rtk_custodian::protocol::GateAnswer>> + Send;
}

pub mod bound;
#[cfg(feature = "gateway")]
mod execution;
#[cfg(all(
    feature = "gateway",
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )
))]
pub mod installed;
#[cfg(feature = "gateway")]
mod reception;
pub mod register;

/// Hand the custodian the maker's latest word on a gift that was carried here. Any other gift needs none.
#[cfg(feature = "gateway")]
async fn carry_standing(endpoint: &Endpoint, gate: &impl Gate, gift: SecretGift) -> Result<()> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    if !crate::is_carried_gift(&gift) {
        return Ok(());
    }
    let word = Box::new(endpoint.carried_proof(gift).await?);
    match gate.ask(GateCall::Standing(word)).await? {
        GateAnswer::Done => Ok(()),
        GateAnswer::Refused(outcome) => Err(outcome.into()),
        _ => Err(Outcome::Malformed.into()),
    }
}

/// Tell the custodian that this endpoint was restored, if it ever was, before anything is spent
/// there (§4.6 step 2). It discards its slices once for each restoration.
pub async fn tell_of_restore(endpoint: &crate::Endpoint, gate: &impl Gate) -> Result<()> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let Some(at) = endpoint.rejoin_state().await?.detected_at else {
        return Ok(());
    };
    match gate.ask(GateCall::EndpointRestored { at }).await? {
        GateAnswer::Done => Ok(()),
        GateAnswer::Refused(outcome) => Err(outcome.into()),
        _ => Err(Outcome::Malformed.into()),
    }
}

/// Carry the custodian's challenge verbatim. Neither carrier supplies its cursors or time.
pub async fn carry_feed<F, Fut>(
    gate: &impl Gate,
    handle: rtk_types::SecretHandleId,
    fetch: F,
) -> Result<()>
where
    F: Fn(rtk_proto::endpoint_feeds::FeedQuery) -> Fut,
    Fut: std::future::Future<Output = Result<crate::secret_gate::CustodianPage>>,
{
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let mut call = GateCall::Feed { handle };
    let mut raced = false;
    for _ in 0..=64 {
        match gate.ask(call).await? {
            GateAnswer::Done => return Ok(()),
            GateAnswer::Feed(query) => {
                let page = fetch(query).await?;
                call = GateCall::ApplyFeed {
                    admission: page.admission,
                    handle,
                    snapshot: page.snapshot,
                    openings: page.openings,
                }
            }
            GateAnswer::Refused(Outcome::PolicyInputStale) if !raced => {
                raced = true;
                call = GateCall::Feed { handle };
            }
            GateAnswer::Refused(outcome) => return Err(outcome.into()),
            _ => return Err(Outcome::Malformed.into()),
        }
    }
    Err(Outcome::PolicyInputStale.into())
}

/// Show the custodian the votes that moved `space` to another server, if any did. Whether the
/// failed page or delivery is worth another try.
pub async fn follow_space(
    sdk: &crate::Endpoint,
    gate: &impl Gate,
    space: rtk_types::SpaceId,
) -> Result<bool> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    // A server that replaced its key first: the votes may already be under the new one.
    let news = sdk.server_key_news().await?;
    let changed = news.is_some();
    if let Some(news) = news {
        match gate.ask(GateCall::FollowKeys(news)).await? {
            GateAnswer::Done => {}
            GateAnswer::Refused(outcome) => return Err(outcome.into()),
            _ => return Err(Outcome::Malformed.into()),
        }
    }
    let moves = sdk.moved_from_home(space).await?;
    if moves.is_empty() {
        return Ok(changed);
    }
    match gate.ask(GateCall::Follow { space, moves }).await? {
        GateAnswer::Done => Ok(true),
        GateAnswer::Refused(outcome) => Err(outcome.into()),
        _ => Err(Outcome::Malformed.into()),
    }
}

/// Whether a page was refused as a custodian refuses one of a server it does not know.
pub fn may_have_moved(error: &crate::SdkError) -> bool {
    matches!(
        rtk_types::HasOutcome::outcome(error),
        Outcome::PolicyInputStale | Outcome::SignatureInvalid | Outcome::NotAdmitted
    )
}

/// Recovery and the original caller race safely on the same outbox binding.
pub async fn queue_copy(
    sdk: &crate::Endpoint,
    space: rtk_types::SpaceId,
    copy: &rtk_custodian::protocol::RelayCopy,
) -> Result<Option<crate::OutboxId>> {
    let (request, intent) = (copy.request, copy.intent);
    if let Some(id) = sdk
        .inspect(move |ctx| crate::outbox::submission(ctx, space, request, intent, true))
        .await?
    {
        return Ok(Some(id));
    }
    let Some(payload) = copy
        .payload
        .as_ref()
        .filter(|p| p.handle.expiry() > sdk.now())
    else {
        return Ok(None);
    };
    let info = sdk.space_info(space).await?;
    let mut compose = crate::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Secret(payload.clone()),
    );
    compose.burn = Some(sdk.secret_burn(space, payload.handle.expiry()).await?);
    sdk.requeue_idempotent(compose, request, intent)
        .await
        .map(Some)
}

/// Retry signed posts left by a lost use reply. Acknowledge only durable outbox entries.
pub async fn drain_uses(
    endpoint: &Endpoint,
    gate: &impl Gate,
    principal: PrincipalId,
    statement_key: rtk_crypto::VerifyingKey,
) -> Result<()> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let mut after = 0;
    let mut failed = Ok(());
    loop {
        let entries = match gate.ask(GateCall::Unposted { principal, after }).await? {
            GateAnswer::Ledger(entries) => entries,
            GateAnswer::Refused(outcome) => {
                return Err(SdkError::Outcome(outcome));
            }
            _ => return Err(SdkError::Outcome(Outcome::Malformed)),
        };
        if entries.is_empty() {
            return failed;
        }
        let mut sequences = Vec::new();
        for entry in entries {
            let scope = entry
                .verify(&statement_key)
                .map_err(domain)?
                .scope
                .filter(|s| s.principal == principal && entry.statement.seq >= after)
                .ok_or(Outcome::Malformed)?;
            after = entry
                .statement
                .seq
                .checked_add(1)
                .ok_or(Outcome::Malformed)?;
            if matches!(
                entry.statement.event,
                rtk_custodian::LedgerEvent::Relay { .. }
            ) {
                match gate
                    .ask(GateCall::RelayCopy {
                        principal,
                        lookup: rtk_custodian::protocol::RelayLookup::Entry(entry.statement.seq),
                    })
                    .await?
                {
                    GateAnswer::RelayCopy(Some(copy)) => {
                        if let Err(error) = queue_copy(endpoint, scope.space, &copy).await {
                            failed = Err(error);
                            continue;
                        }
                    }
                    GateAnswer::RelayCopy(None) => {}
                    GateAnswer::Refused(outcome) => return Err(outcome.into()),
                    _ => return Err(Outcome::Malformed.into()),
                }
            }
            match queue_ledger(endpoint, scope.space, &entry).await {
                Ok(_) => sequences.push(entry.statement.seq),
                Err(error) => failed = Err(error),
            }
        }
        if !sequences.is_empty() {
            match gate
                .ask(GateCall::Queued {
                    principal,
                    sequences,
                })
                .await?
            {
                GateAnswer::Done | GateAnswer::Refused(Outcome::NotFound) => {}
                GateAnswer::Refused(outcome) => return Err(outcome.into()),
                _ => return Err(Outcome::Malformed.into()),
            }
        }
    }
}
/// Publish only to the audience signed for this generation, including on gateway use.
pub async fn queue_ledger(
    endpoint: &Endpoint,
    space: rtk_types::SpaceId,
    ledger: &rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
) -> Result<crate::OutboxId> {
    if ledger.statement.event == rtk_custodian::LedgerEvent::Use {
        rtk_env::failpoint!("secret.use.before_queue")
            .map_err(|_| SdkError::Outcome(Outcome::Failed))?;
    }
    let body = rtk_codec::to_vec(ledger).map_err(domain)?;
    if ledger
        .statement
        .scope
        .is_some_and(|scope| scope.space != space)
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    queue_record(
        endpoint,
        space,
        &ledger.statement.readers,
        crate::secret_audit::CONTROL,
        body,
    )
    .await
}
/// Persist local evidence only after the custodian returned a reveal and its use was published.
/// Replaying the publication after a crash writes the same space position.
pub async fn published_reveal(
    endpoint: &Endpoint,
    space: rtk_types::SpaceId,
    sequence: rtk_types::Seq,
    generation: rtk_types::Generation,
    ledger: &rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
    signers: Vec<rtk_proto::ControllerKeyId>,
) -> Result<()> {
    let rtk_custodian::LedgerEvent::Reveal { device, recipient } = ledger.statement.event else {
        return Err(Outcome::TargetMismatch.into());
    };
    let at = ledger.statement.at;
    let handle = ledger.statement.handle;
    endpoint
        .run(move |ctx| {
            if recipient != ctx.principal()? {
                return Err(Outcome::TargetMismatch.into());
            }
            crate::diagnostics::record_action(
                ctx.tx,
                &rtk_explain::explain::ControllerAction {
                    signers,
                    at,
                    space,
                    sequence,
                    action: rtk_explain::explain::ControllerUse::Reveal {
                        handle,
                        generation,
                        device,
                    },
                },
            )
        })
        .await
}

/// Queue a sealed, idempotent record in the secret's space (§7.11).
pub async fn queue_record(
    endpoint: &crate::Endpoint,
    space: rtk_types::SpaceId,
    readers: &std::collections::BTreeSet<PrincipalId>,
    name: &str,
    body: Vec<u8>,
) -> Result<crate::OutboxId> {
    if readers.is_empty() {
        return Err(Outcome::PolicyDenied.into());
    }
    let position = endpoint.space_position(space).await.map_err(domain)?;
    let intent =
        rtk_proto::tagged_digest("ratatoskr.secret.use-ledger-post", &(space, readers, &body))
            .map_err(domain)?;
    let key =
        rtk_types::RequestId::from_bytes(intent[..16].try_into().map_err(|_| Outcome::Malformed)?);
    let mut compose = crate::Compose::new(
        space,
        position.main_thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: name.into(),
            body,
        }),
    );
    compose.audience = rtk_proto::Audience::Principals(readers.clone());
    endpoint
        .send_idempotent(compose, key, intent)
        .await
        .map_err(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_secrets::{CustodianId, policy::Recipient};

    /// SEC-7.11-RECIPIENT-PAIR: a key counts only beside the principal it belongs to, in one row.
    #[test]
    fn a_policy_names_this_custodian_only_together_with_its_principal() {
        let [me, other] = [1, 2].map(|id| PrincipalId::from_bytes([id; 16]));
        let [current, earlier, foreign] =
            [3, 4, 5].map(|key| rtk_crypto::X25519Public::from_bytes([key; 32]));
        let row = |principal, key: rtk_crypto::X25519Public| Recipient {
            device: None,
            principal,
            agent: false,
            custodian: CustodianId::from(key),
        };
        let own = [current, earlier];
        for (rows, takes, what) in [
            (vec![row(me, current)], true, "its own row"),
            (
                vec![row(other, foreign), row(me, earlier)],
                true,
                "a key from before a rotation, beside somebody else's row",
            ),
            (vec![row(other, current)], false, "its key, another's name"),
            (
                vec![row(me, foreign), row(other, current)],
                false,
                "its name and its key in two rows",
            ),
            (
                vec![row(me, earlier), row(other, current)],
                false,
                "a second row that gives its key away",
            ),
            (vec![row(me, foreign)], false, "its name, another key"),
            (Vec::new(), false, "nobody"),
        ] {
            assert_eq!(names_only(&rows, &own, me), takes, "{what}");
        }
    }
}
