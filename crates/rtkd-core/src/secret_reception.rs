//! Receiving a secret sealed to this device's custodian (PRD §7.11 S1 and S2 sequences, "Import
//! from another device", §4.7): what the endpoint checks before the custodian is handed the
//! message, and what ends it there again.
//!
//! The endpoint supplies only what identity and KT say: whose the policy issuer is, the statement
//! keys of the custodians the policies name, and who confirmed the activation. The custodian
//! verifies every signature those keys made and opens the envelope; no value reaches this
//! process. The recipient's own token issuer is made here and pinned with the acceptance.
//!
//! A delivery keeps the creator's message as its root. The relayer's
//! signed transfer accounts for the child slice. [`rtk_sdk::SecretStanding`]
//! decides whether it still stands here and at every use. How its end reaches the
//! custodian is in [`crate::secret_ends`]. The same round keeps this device's word on what it gave
//! itself ([`rtk_sdk::Endpoint::vouch_for_secrets`]).
use crate::custody::CustodianPeer;
use crate::endpoint::EndpointRuntime;
use crate::ops::{DispatchContext, domain};
use crate::secret_state::{self, Received};
use crate::{Error, Result};
use rtk_custodian::PolicyBundle;
use rtk_custodian::protocol::{AcceptFacts, DeviceActivation, GateAnswer, GateCall, GrantFacts};
use rtk_sdk::SecretGift;
use rtk_types::{CustodianClass, HasOutcome, MessageRef, Outcome, PrincipalId, SecretHandleId};
use std::sync::Arc;
use std::time::Duration;

/// How often revocations and burns are carried to the custodian without a change to wake for.
const ROUND: Duration = Duration::from_secs(30);
/// How soon an agent made while the daemon runs has its secrets kept too.
const NEW_AGENTS: Duration = Duration::from_secs(2);

impl DispatchContext {
    /// Keep the secrets of every agent of this installation, each with its own records, in line
    /// with the custodian they share.
    pub async fn run_secret_reception(self: Arc<Self>) {
        let stop = self.lifecycle.shutdown.clone();
        let mut agents = tokio::task::JoinSet::new();
        agents.spawn(self.clone().keep_secrets());
        let mut kept = std::collections::BTreeSet::new();
        while !stop.is_cancelled() {
            for (endpoint, state_dir) in self.agents.bindings().await {
                if kept.insert(endpoint.device()) {
                    agents.spawn(Arc::new(self.acting_as(endpoint, state_dir)).keep_secrets());
                }
            }
            tokio::select! {
                () = stop.cancelled() => break,
                () = tokio::time::sleep(NEW_AGENTS) => {}
            }
        }
        while let Some(ended) = agents.join_next().await {
            if let Err(error) = ended {
                tracing::warn!(target: "rtk_service", %error, "an agent's secrets were not kept to the end");
            }
        }
    }

    /// Hand every secret sealed to this endpoint over to the custodian as it arrives, and end those
    /// whose handle was revoked or whose message burned.
    async fn keep_secrets(self: Arc<Self>) {
        let stop = self.lifecycle.shutdown.clone();
        let (Some(endpoint), Some(custodian)) = (self.endpoint.clone(), self.custodian.clone())
        else {
            return;
        };
        let mut changes = endpoint.endpoint().changes();
        let mut certified = false;
        let mut refreshed: Option<tokio::time::Instant> = None;
        let mut told = crate::secret_ends::Told::new();
        while !stop.is_cancelled() {
            // The custodian's key and class can change while it runs.
            let round = refreshed.is_none_or(|at| at.elapsed() >= ROUND);
            if !certified || round {
                certified = state_custodian(&self, &endpoint, &custodian).await;
            }
            if let Err(error) = repair_deliveries(&endpoint, &custodian, round).await {
                tracing::warn!(target:"rtk_service",%error,"delivery repair waits");
            }
            if let Err(error) = receive(&self, &endpoint, &custodian).await {
                tracing::warn!(target: "rtk_service", %error, "received secrets wait");
            }
            // Revocation reaches the custodian on its own within the feed's freshness bound (§3.9),
            // not only when something here is next used.
            if round {
                refreshed = Some(tokio::time::Instant::now());
                if let Err(error) = refresh(&self, &endpoint).await {
                    tracing::info!(target: "rtk_service", %error, "the revocation feed waits");
                }
                crate::secret_ends::next_round(&mut told);
            }
            if let Err(error) =
                crate::secret_ends::settle(&self, &endpoint, &custodian, &mut told).await
            {
                tracing::warn!(target: "rtk_service", %error, "ended secrets wait");
            }
            if let Err(error) = drain_uses(&endpoint, &custodian).await {
                tracing::warn!(target: "rtk_service", outcome = %error.outcome(), "use ledger publication waits");
            }
            // After that, so that it vouches for nothing this daemon knows to be over.
            if let Err(error) = endpoint.endpoint().vouch_for_secrets().await {
                tracing::warn!(target: "rtk_service", %error, "the word on given secrets waits");
            }
            tokio::select! {
                () = stop.cancelled() => break,
                changed = changes.changed() => if changed.is_err() { break; },
                () = tokio::time::sleep(ROUND) => {}
            }
        }
    }
}

/// A lost reply leaves the same duty as a crash before enqueue. The signed
/// scope survives revocation. Queueing is idempotent across a lost acknowledgment.
pub(crate) async fn drain_uses(runtime: &EndpointRuntime, custodian: &CustodianPeer) -> Result<()> {
    let principal = runtime.principal();
    let mut after = 0;
    let mut failed = Ok(());
    loop {
        let entries = match custodian
            .gate(GateCall::Unposted { principal, after })
            .await?
        {
            GateAnswer::Ledger(entries) => entries,
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "pending use records"));
            }
            _ => return Err(Error::malformed("pending use records")),
        };
        if entries.is_empty() {
            return failed;
        }
        let statement_key = custodian.describe().await?.identity.statement_key;
        let mut sequences = Vec::new();
        for entry in entries {
            let scope = entry
                .verify(&statement_key)
                .map_err(domain)?
                .scope
                .filter(|s| s.principal == principal && entry.statement.seq >= after)
                .ok_or_else(|| Error::malformed("pending use scope"))?;
            after = entry
                .statement
                .seq
                .checked_add(1)
                .ok_or_else(|| Error::malformed("ledger sequence"))?;
            if matches!(
                entry.statement.event,
                rtk_custodian::LedgerEvent::Relay { .. }
            ) {
                match custodian
                    .gate(GateCall::RelayCopy {
                        principal,
                        lookup: rtk_custodian::protocol::RelayLookup::Entry(entry.statement.seq),
                    })
                    .await?
                {
                    GateAnswer::RelayCopy(Some(copy)) => {
                        if let Err(error) = crate::ops::secret::relay::queue_copy(
                            runtime.endpoint(),
                            scope.space,
                            &copy,
                        )
                        .await
                        {
                            failed = Err(error);
                            continue;
                        }
                    }
                    GateAnswer::RelayCopy(None) => {}
                    GateAnswer::Refused(outcome) => {
                        return Err(Error::refused(outcome, "pending relay"));
                    }
                    _ => return Err(Error::malformed("pending relay")),
                }
            }
            match crate::ops::secret::queue_ledger(runtime.endpoint(), scope.space, &entry).await {
                Ok(_) => sequences.push(entry.statement.seq),
                Err(error) => failed = Err(error),
            }
        }
        if !sequences.is_empty() {
            crate::secret_ends::tell(
                custodian,
                GateCall::Queued {
                    principal,
                    sequences,
                },
            )
            .await?;
        }
    }
}

/// Certify a managed or remote custodian for this principal's KT entry, at the class it earns
/// toward any caller (§4.1, §17.5). An installed one is certified for the installation's own
/// principal each maintenance round, where its construction is checked, and the class that is then
/// in force is stated here for its other agents.
async fn state_custodian(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
) -> bool {
    let stated = async {
        let info = custodian.describe().await?;
        // What a remote one earns shows in its answer.
        let class = match custodian.published_class() {
            Some(class) => class,
            None if context.agents.installation_of(endpoint).await.is_none() => return Ok(()),
            None => context.current_classes().await.custodian,
        };
        let statement = &info.conformance.statement;
        endpoint
            .endpoint()
            .certify_custodian(
                info.identity.custodian_key,
                info.identity.statement_key,
                info.identity.earlier.clone(),
                class,
                statement.digest().map_err(domain)?,
            )
            .await
            .map_err(domain)
    };
    match stated.await {
        Ok(()) => true,
        Err(error) => {
            let error: Error = error;
            tracing::warn!(target: "rtk_service", %error, "this device's custodian is not certified");
            false
        }
    }
}

/// Whether an acceptance that ended so says nothing of the secret: evidence, a declaration or a
/// peer that is not there now may be there at the next round, and so may this device's disk.
fn waits(outcome: &Outcome) -> bool {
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

/// Whether a custodian that stands apart from this user withholds its class now.
async fn withheld(context: &DispatchContext, custodian: &CustodianPeer) -> bool {
    !matches!(custodian, CustodianPeer::Local(_))
        && context.current_classes().await.custodian == CustodianClass::Sc3
}

/// Requests survive a restart. A missing original is an answer, while
/// refreshing the device's certificate or the feed can be retried.
async fn repair_deliveries(
    endpoint: &EndpointRuntime,
    peer: &CustodianPeer,
    round: bool,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    let requests = sdk.secret_delivery_requests().await.map_err(domain)?;
    // The identity journal and feed can still predate the new key.
    // Rate-limit refresh independently of wakes from our own writes.
    if round
        && requests.iter().any(|r| r.next.is_some())
        && let Ok(client) = endpoint.sequencer().await
    {
        let _ = client.refresh_authority().await;
        let _ = sdk.sync_member_identities(&client).await;
    }
    for request in requests {
        super::ops::secret::require_native(endpoint)?;
        let id = request.id;
        let Some(next) = request.next else {
            let Some(receipt) = request.receipt else {
                continue;
            };
            let proof = if peer.stands_apart() {
                let Ok(proof) = crate::ops::secret::recipients::evidence(
                    endpoint,
                    request.recipient,
                    request.device,
                )
                .await
                else {
                    continue;
                };
                Some(Box::new(proof))
            } else {
                None
            };
            if crate::secret_ends::tell(peer, GateCall::Delivered { receipt, proof })
                .await
                .is_err()
            {
                continue;
            }
            sdk.forget_secret_delivery(id).await.map_err(domain)?;
            continue;
        };
        let replacement = async {
            let payload = sdk.outgoing_secret(&request).await.map_err(domain)?;
            sdk.require_secret_standing(request.gift)
                .await
                .map_err(domain)?;
            let source = endpoint.kt_reader().await.ok();
            let recipient = sdk
                .delivery_recipient(&request, source.as_ref())
                .await
                .map_err(domain)?;
            if recipient.custodian_key != next
                || sdk
                    .custodian_statement_key(request.recipient, request.previous, source.as_ref())
                    .await
                    .map_err(domain)?
                    != recipient.statement_key
            {
                return Err(Error::refused(
                    Outcome::PolicyInputStale,
                    "the new custodian certificate is not current",
                ));
            }
            if request.recipient != request.gift.creator {
                let bundle = PolicyBundle::decode(&payload.policy).map_err(domain)?;
                crate::ops::secret::recipients::floor(&bundle.policy, &recipient)?;
            }
            let proof = if peer.stands_apart() {
                Some(Box::new(
                    crate::ops::secret::recipients::evidence(
                        endpoint,
                        request.recipient,
                        request.device,
                    )
                    .await?,
                ))
            } else {
                None
            };
            match peer.gate(GateCall::Redeliver { id, next, proof }).await? {
                GateAnswer::Redelivered(envelope) => Ok(envelope),
                GateAnswer::Refused(outcome) => {
                    Err(Error::refused(outcome, "repairing a secret envelope"))
                }
                _ => Err(Error::malformed("custodian redelivery reply")),
            }
        }
        .await;
        let envelope = match replacement {
            Ok(envelope) => Some(envelope),
            Err(error) if waits(&error.outcome()) => continue,
            Err(_) => None,
        };
        if let Err(error) = sdk.answer_secret_delivery(request, envelope).await {
            tracing::warn!(target:"rtk_service",%error,"answer to a late delivery waits");
        }
    }
    Ok(())
}

async fn receive(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    let waiting = sdk.received_secrets().await.map_err(domain)?;
    // A custodian apart from this user withholds its class after a start until KT was seen to
    // carry its statement. Until then it refuses every S2 secret, which says nothing of the
    // secret: they wait.
    if waiting.is_empty() || withheld(context, custodian).await {
        return Ok(());
    }
    for given in waiting {
        let message = given.message;
        match accept(context, endpoint, custodian, given.gift, message).await {
            Ok(held) => {
                if !at_first_use(endpoint, custodian, given.gift.creator)
                    && let Err(error) = sdk.acknowledge_secret_delivery(message).await
                {
                    tracing::warn!(target:"rtk_service",%error,"receipt of the secret could not be queued");
                }
                tracing::info!(target: "rtk_service", handle = %held, "a received secret is in custody");
            }
            // Evidence or a peer that is not there now may be there at the next round.
            Err(error) if waits(&error.outcome()) => {
                tracing::info!(target: "rtk_service", %error, "a received secret waits");
                continue;
            }
            Err(error) => {
                // The class can go while the secret is handed over, as when the custodian started
                // again with another build: that says nothing of the secret either.
                if error.outcome() == Outcome::UnsupportedForRecipient
                    && withheld(context, custodian).await
                {
                    tracing::info!(target: "rtk_service", %error, "a received secret waits for its custodian");
                    return Ok(());
                }
                tracing::warn!(target: "rtk_service", %error, "a received secret was refused");
                if message.space != given.gift.space
                    || sdk
                        .secret_delivery_notice(given.gift.handle)
                        .await
                        .map_err(domain)?
                        .is_some()
                {
                    sdk.record_secret_refusal(message, error.outcome())
                        .await
                        .map_err(domain)?;
                }
                // A refused copy must never retire a handle already in use.
                // Only clean up the exact interrupted handover.
                if !secret_state::load_received(&context.state_dir, given.gift.handle)?
                    .is_some_and(|r| !r.accepted && r.message == message)
                {
                    sdk.secret_handed_over(message).await.map_err(domain)?;
                    continue;
                }
                let (handle, generation) = (given.gift.handle, given.gift.generation);
                if let Err(error) =
                    crate::secret_ends::tell(custodian, GateCall::Retire { handle, generation })
                        .await
                {
                    tracing::info!(target: "rtk_service", %error, "a refused secret waits");
                    continue;
                }
            }
        }
        sdk.secret_handed_over(message).await.map_err(domain)?;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
    }
    Ok(())
}

/// Verify one received secret as far as an endpoint can and hand it to the custodian. `given` is
/// what its message said when it was read.
async fn accept(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    given: SecretGift,
    message: MessageRef,
) -> Result<SecretHandleId> {
    super::ops::secret::require_native(endpoint)?;
    let sdk = endpoint.endpoint();
    let refused = |error: rtk_sdk::SdkError, what| Error::refused(error.outcome(), what);
    endpoint
        .sequencer()
        .await?
        .refresh_authority()
        .await
        .map_err(domain)?;
    // One sealed before this custodian rotated its key is still its own (§4.5).
    let identity = custodian.describe().await?.identity;
    let mut own = vec![identity.custodian_key];
    own.extend(identity.earlier);
    let mut found = Err(Outcome::NotVisible.into());
    for key in &own {
        found = sdk.secret_for_custodian(message, *key).await;
        if !matches!(&found, Err(error) if error.outcome() == Outcome::NotVisible) {
            break;
        }
    }
    let verified = found.map_err(|error: rtk_sdk::SdkError| refused(error, "received secret"))?;
    let sender = verified.sender();
    let payload = verified.into_payload();
    let bundle = PolicyBundle::decode(&payload.policy).map_err(domain)?;
    let policy = bundle.policy.clone();
    let source = endpoint.kt_reader().await.ok();
    let source = source.as_ref();
    let authority = payload
        .authority
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::SignatureInvalid, "no creator's statement"))?;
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
        return Err(Error::refused(
            Outcome::SignatureInvalid,
            "the creator's statement is of another secret",
        ));
    }
    if !names_only(&policy.recipients, &own, endpoint.principal()) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the policy does not name this principal together with this device's custodian",
        ));
    }
    if payload.handle.uses().len() != policy.uses.len()
        || payload.handle.uses().iter().any(|shown| {
            !policy
                .uses
                .iter()
                .any(|clause| clause.name == shown.name && clause.class == shown.class)
        })
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the handle shows other uses than the creator signed",
        ));
    }
    sdk.check_secret_authority(authority, source)
        .await
        .map_err(|error| refused(error, "the secret's creator"))?;
    if bundle.relays.is_empty()
        && !sdk.original_secret_message(message).await.map_err(domain)?
        && (!stated
            .onward
            .as_ref()
            .is_some_and(|ids| ids.contains(&endpoint.device()))
            || !policy.relayable_to(&rtk_proto::RelayTarget::Principal(endpoint.principal())))
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "no permission to carry this copy",
        ));
    }
    let uses = policy
        .uses
        .iter()
        .map(|clause| (clause.name.clone(), clause.class))
        .collect();
    sdk.secret_consented(message, uses)
        .await
        .map_err(|error| refused(error, "consent to the secret"))?;
    // Fellow recipients sign the reservations of a sequenced budget.
    let mut relay_signers = Vec::new();
    let mut sources = vec![(gift.creator, Some(gift.device))];
    if let Some(root) = &bundle.root {
        let mut parent = root;
        let mut after = gift.after;
        for transfer in &bundle.relays {
            let cert = &transfer.statement;
            let invalid =
                || Error::refused(Outcome::SignatureInvalid, "relay source or log position");
            let from = parent
                .recipients
                .iter()
                .find(|r| r.custodian == cert.source)
                .ok_or_else(invalid)?;
            let device = from.device.ok_or_else(invalid)?;
            if cert.after < after
                || cert.after >= message.seq
                || !sdk
                    .secret_relayer_stayed(gift.space, device, cert.after)
                    .await
                    .map_err(domain)?
            {
                return Err(invalid());
            }
            let key = rtk_crypto::X25519Public::from_bytes(from.custodian.0);
            let signer = sdk
                .custodian_statement_key(from.principal, key, source)
                .await
                .map_err(domain)?;
            transfer.verify(&signer).map_err(|_| invalid())?;
            relay_signers.push((key, signer));
            sources.push((from.principal, Some(device)));
            parent = &cert.child;
            after = cert.after;
        }
        if parent != &policy || sources.last().and_then(|p| p.1) != Some(sender) {
            return Err(Error::refused(
                Outcome::SignatureInvalid,
                "relay sender or child policy",
            ));
        }
        if !endpoint.revoked_among(sources.clone()).await?.is_empty() {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "retired relay source",
            ));
        }
    }
    if policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced {
        if message.space != gift.space {
            return Err(Error::refused(
                Outcome::SecretBudgetUnreachable,
                "This budget needs the original space's spend register. Ask the giver for a partitioned slice or delivery in the original space.",
            ));
        }
        for named in &policy.recipients {
            let named_key = rtk_crypto::X25519Public::from_bytes(named.custodian.0);
            if own.contains(&named_key) {
                continue;
            }
            let signer = sdk
                .custodian_statement_key(named.principal, named_key, source)
                .await
                .map_err(|error| refused(error, "a custodian the policy names"))?;
            relay_signers.push((named_key, signer));
        }
    }
    let (activation, grants) = confirmed(endpoint, &bundle, source).await?;
    let handle = gift.handle;
    let _write = secret_state::lock(handle).await;
    secret_state::require_not_ended(&context.state_dir, handle)?;
    let held = secret_state::load_received(&context.state_dir, handle)?;
    // The same message again, or an older generation, changes nothing.
    if let Some(held) = &held
        && held.accepted
        && gift.generation <= held.gift.generation
    {
        if gift.generation == held.gift.generation && held.policy != policy {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "already holding a different share of this generation",
            ));
        }
        return Ok(handle);
    }
    if payload
        .envelopes
        .iter()
        .any(|e| e.custodian_key != identity.custodian_key)
    {
        if matches!(
            sdk.secret_standing(gift).await.map_err(domain)?,
            rtk_sdk::SecretStanding::Ended(_)
        ) {
            return Err(Error::refused(
                Outcome::SecretUseDenied { reason: None },
                "this gift ended before delivery",
            ));
        }
        sdk.request_secret_delivery(message, identity.custodian_key)
            .await
            .map_err(domain)?;
        tracing::warn!(target:"rtk_service",%handle,"this gift reached a retired key. Its sender was asked to seal it again");
        return Err(Error::refused(
            Outcome::PolicyInputStale,
            "waiting for the same gift at the new key",
        ));
    }
    crate::secret_ends::require_standing(endpoint, gift).await?;
    let keys = endpoint.policy_keys(true).await?;
    // A rotation keeps the issuer this recipient already uses for the handle, and an acceptance
    // that was cut off the one the custodian may have pinned.
    let (issuer, root) = match &held {
        Some(held) => (held.issuer.clone(), held.facts.recipient_root),
        None => {
            let (issuer, wrapped) = secret_state::new_issuer(keys.as_ref(), handle)?;
            (wrapped, Some(issuer.root().map_err(domain)?))
        }
    };
    let facts = AcceptFacts {
        creator_root: rtk_policy::CapabilityRoot::from_bytes(stated.root),
        space: message.space,
        sequencer: Some(sdk.sequencer_key(message.space).await.map_err(domain)?),
        twin_of: None,
        origin: stated.origin,
        relay_signers,
        activation,
        recipient_root: root,
        held_before: false,
    };
    let mut received = Received {
        sources,
        disclosure: Default::default(),
        gift,
        message,
        accepted: false,
        policy,
        payload: Some(payload.clone()),
        facts: facts.clone(),
        grants,
        issuer,
    };
    let new = held.is_none();
    if !held.is_some_and(|held| held.accepted) {
        secret_state::save_received(&context.state_dir, &received)?;
    }
    if !at_first_use(endpoint, custodian, gift.creator) {
        match custodian.gate(GateCall::Accept { payload, facts }).await? {
            GateAnswer::Accepted(_) => {}
            GateAnswer::Refused(Outcome::DecryptFailed)
                if custodian.describe().await?.identity.custodian_key != identity.custodian_key =>
            {
                return Err(Error::refused(
                    Outcome::PolicyInputStale,
                    "the receiving key changed during handover",
                ));
            }
            GateAnswer::Refused(outcome) => {
                // An issuer kept from before may be the one the custodian has pinned.
                if new && !waits(&outcome) {
                    secret_state::remove_received(&context.state_dir, handle)?;
                }
                return Err(Error::refused(outcome, "this device's custodian"));
            }
            _ => return Err(Error::malformed("custodian acceptance reply")),
        }
    }
    rtk_env::failpoint!("secret.received.accepted")
        .map_err(|_| Error::refused(Outcome::Failed, "received secret"))?;
    received.accepted = true;
    received.facts.held_before = !at_first_use(endpoint, custodian, gift.creator);
    secret_state::save_received(&context.state_dir, &received)?;
    Ok(handle)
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

/// The creator's activation and its pass-through grants to this principal, where the message
/// carries them and the creator's identity bears them out (§25 D4, §20.1). A grant without that
/// evidence is none: the use it names then asks for one.
async fn confirmed(
    endpoint: &EndpointRuntime,
    bundle: &PolicyBundle,
    source: Option<&rtk_sdk::KtSource>,
) -> Result<(Option<DeviceActivation>, Vec<GrantFacts>)> {
    let Some(confirmation) = &bundle.activation else {
        return Ok((None, Vec::new()));
    };
    let root = bundle.root.as_ref().unwrap_or(&bundle.policy);
    let (device_key, controllers) = endpoint
        .endpoint()
        .check_creator_ceremony(root.creator, confirmation, source)
        .await
        .map_err(|error| Error::refused(error.outcome(), "the creator's activation"))?;
    let activation = DeviceActivation {
        confirmation: confirmation.clone(),
        device_key,
    };
    if confirmation.statement.rendered
        != rtk_custodian::ingest::activation_grant_digest(root, &bundle.grants)
    {
        return Ok((Some(activation), Vec::new()));
    }
    let me = endpoint.principal();
    let mut granted: Vec<GrantFacts> = Vec::new();
    for clause in &bundle.policy.uses {
        let mut signers = std::collections::BTreeSet::new();
        let mut first = None;
        for grant in bundle.grants.iter().filter(|grant| {
            grant.statement.recipient == me && grant.statement.use_name == clause.name
        }) {
            let Some(key) = controllers
                .keys()
                .iter()
                .find_map(|material| match material {
                    rtk_proto::KeyMaterial::Ed25519(key) if grant.verify(key).is_ok() => Some(*key),
                    _ => None,
                })
            else {
                continue;
            };
            signers.insert(rtk_proto::KeyMaterial::Ed25519(key).id().map_err(domain)?);
            first.get_or_insert((grant, key));
        }
        if let Some((grant, key)) = first
            && signers.len() >= usize::from(controllers.use_threshold())
        {
            granted.push(crate::ops::secret::confirmed_grant(grant, key));
        }
    }
    Ok((Some(activation), granted))
}

/// Whether a secret of `creator`'s reaches this custodian only with its first use: one that runs as
/// this user takes it in for a use from a confined cell alone (`rtk run`), as for one created on
/// this device (§17.5).
pub(crate) fn at_first_use(
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    creator: PrincipalId,
) -> bool {
    creator == endpoint.principal() && matches!(custodian, CustodianPeer::Local(_))
}

/// Read the revocation feed, where a received secret still counts on it, or this device's word on one
/// it gave.
async fn refresh(context: &DispatchContext, endpoint: &EndpointRuntime) -> Result<()> {
    if !secret_state::has_received_payload(&context.state_dir)?
        && !endpoint.endpoint().vouching_waits().await.map_err(domain)?
    {
        return Ok(());
    }
    endpoint
        .sequencer()
        .await?
        .refresh_authority()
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
