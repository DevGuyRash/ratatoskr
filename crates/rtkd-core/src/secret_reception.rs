//! Receiving a secret sealed to this device's custodian (PRD §7.11 S1 and S2 sequences, "Import
//! from another device", §4.7): what the endpoint checks before the custodian is handed the
//! message, and what ends it there again.
//!
//! The endpoint supplies only what identity and KT say: whose the policy issuer is, the statement
//! keys of the custodians the policies name, and who confirmed the activation. The custodian
//! verifies every signature those keys made and opens the envelope; no value reaches this
//! process. The recipient's own token issuer is made here and pinned with the acceptance.
//!
//! In this version a secret goes to its creator's own devices alone
//! ([`crate::secret_sharing::with_others`]); the rows about other recipients and relayed shares
//! describe what is built behind that gate, which nobody has shown to hold yet.
//!
//! # What the creator takes back ends everywhere (§7.11 "Revoke and burn", §3.9)
//!
//! One question decides it for every use: [`rtk_sdk::SecretStanding`], asked with the creator the
//! signed policy names and the space the secret was created in. A revocation is journaled in that
//! space by its broker, for any member, with the name of whoever asked; only the creator's counts.
//! A feed older than the revocation bound (5 minutes) stops every use as well.
//!
//! | Where it can be | revoke | burn of the creator's message | expiry | creator leaves the space | creator loses `secret:create` | recipient leaves or is removed |
//! |---|---|---|---|---|---|---|
//! | creator's own custodian | `ops::secret::revoke`, before the journal; [`end_created`] goes on asking the journal | [`end_created`] | custodian, at every use | its device is out of the space: standing | can still revoke and burn | not applicable |
//! | direct recipient | standing; [`end_received`] tells the custodian | [`end_received`] deletes the envelope | custodian, at every use | standing | as before | standing; [`end_received`] |
//! | relayed share | as a direct recipient | [`end_created`] revokes the handle: then as revoke | custodian, at every use | standing | as before | standing; [`end_received`] |
//! | another device of the creator | standing, at every use; [`end_received`] tells the custodian; only the creating device can revoke, since only it has the record | as a direct recipient | custodian | standing | as before | standing |
//! | older generation after a rotation, direct recipient | replaced in custody by the newer one (`Custodian::accept`); not at a recipient the new generation leaves out, where [`note`] ends it in the daemon | the newest message counts; burning an earlier one ends nothing more | custodian | standing | as before | standing |
//! | older generation, relayed share | the handle is revoked for all generations | [`note`] ended it when the newer message arrived; the custodian is **not** told, since it would then refuse a relay of the newer one | custodian | standing | as before | standing |
//! | message still in the creator's outbox | the revocation is journaled first; [`accept`] refuses the secret on arrival | it cannot be burned before it is sequenced; `Record::outbox` finds it afterwards | [`accept`] | standing | as before | never arrives |
//! | offer with a yes, nothing sealed yet | the sealer checks standing before a relay; a put has no handle to revoke before its record | not applicable | the policy is refused when sealed | nothing is sealed by who is not in the space | the put is refused | sealing needs a member |
//! | custodian restored from an older backup | the daemon keeps `ended` and drops the envelope (`Usable::load`); [`remind`] tells the custodian again | the same | custodian | standing | as before | standing |
//! | older generation still waiting when the newer one arrives | the handle is revoked | as above | [`accept`] | standing | as before | [`note`] reads every message first and [`accept`] refuses a replaced generation |
//! | creator's device leaves or is removed before the journal has the end | [`end_created`] asks the broker all the same, which takes it from any device of a principal on its roster | the same | custodian | standing, once nobody of that principal is left | as before | as before |
//! | space contradicted, or this device waits to be readmitted | standing is unknown: uses wait, and [`receive`] waits | the same, once the feed is read again | custodian | the same | as before | standing |
//! | device away or cut off from the broker | the feed goes stale: no use after 5 minutes | the same | custodian | the same | as before | the same |
//!
//! Not covered: a daemon that ignores all this can go on using what its custodian holds until the
//! custodian is told or the policy expires, since a custodian reads no feed itself; the value a
//! pass-through use already gave a tool; a revocation asked for at another broker than the one
//! that sequences the space; and a creator that left and came back before a device that was away
//! read its feed, to which the secret then seems never to have ended.
use crate::custody::CustodianPeer;
use crate::endpoint::EndpointRuntime;
use crate::ops::{DispatchContext, domain};
use crate::secret_state::{self, Received};
use crate::{Error, Result};
use rtk_custodian::PolicyBundle;
use rtk_custodian::protocol::{AcceptFacts, DeviceActivation, GateAnswer, GateCall, GrantFacts};
use rtk_sdk::SecretStanding;
use rtk_types::{
    CustodianClass, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, SecretHandleId,
};
use std::sync::Arc;
use std::time::Duration;

/// How often revocations and burns are carried to the custodian without a change to wake for.
const ROUND: Duration = Duration::from_secs(30);

impl DispatchContext {
    /// Hand every secret sealed to this device's custodian over as it arrives, and end those
    /// whose handle was revoked or whose message burned.
    pub async fn run_secret_reception(self: Arc<Self>) {
        let stop = self.lifecycle.shutdown.clone();
        let (Some(endpoint), Some(custodian)) = (self.endpoint.clone(), self.custodian.clone())
        else {
            return;
        };
        let mut changes = endpoint.endpoint().changes();
        let mut certified = false;
        let mut refreshed: Option<tokio::time::Instant> = None;
        while !stop.is_cancelled() {
            if !certified {
                certified = state_custodian(&endpoint, &custodian).await;
            }
            if let Err(error) = receive(&self, &endpoint, &custodian).await {
                tracing::warn!(target: "rtk_service", %error, "received secrets wait");
            }
            // Revocation reaches the custodian on its own within the feed's freshness bound (§3.9),
            // not only when something here is next used.
            if refreshed.is_none_or(|at| at.elapsed() >= ROUND) {
                refreshed = Some(tokio::time::Instant::now());
                if let Err(error) = refresh(&self, &endpoint).await {
                    tracing::info!(target: "rtk_service", %error, "the revocation feed waits");
                }
                if let Err(error) = remind(&self, &custodian).await {
                    tracing::warn!(target: "rtk_service", %error, "ended secrets wait");
                }
            }
            if let Err(error) = end(&self, &endpoint, &custodian).await {
                tracing::warn!(target: "rtk_service", %error, "ended secrets wait");
            }
            tokio::select! {
                () = stop.cancelled() => break,
                changed = changes.changed() => if changed.is_err() { break; },
                () = tokio::time::sleep(ROUND) => {}
            }
        }
    }
}

/// Certify a managed or remote custodian for this principal's KT entry, at the class it earns
/// toward any caller (§4.1, §17.5). An installed one is certified each maintenance round, where
/// its construction is checked.
async fn state_custodian(endpoint: &EndpointRuntime, custodian: &CustodianPeer) -> bool {
    let stated = async {
        let Some(class) = custodian.published_class() else {
            return Ok(());
        };
        let info = custodian.describe().await?;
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

async fn receive(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    // Every message first says which generation is its creator's newest: an older one that waits
    // beside it is replaced already. One that cannot be read holds up no other.
    let mut waiting = Vec::new();
    for message in sdk.received_secrets().await.map_err(domain)? {
        match note(context, endpoint, message).await {
            Ok(true) => waiting.push(message),
            Err(error) if waits(&error.outcome()) => {
                tracing::info!(target: "rtk_service", %error, "a secret message waits");
            }
            read => {
                if let Err(error) = read {
                    tracing::warn!(target: "rtk_service", %error, "a secret message was refused");
                }
                sdk.secret_handed_over(message, None)
                    .await
                    .map_err(domain)?;
            }
        }
    }
    // A custodian apart from this user withholds its class after a start until KT was seen to
    // carry its statement. Until then it refuses every S2 secret, which says nothing of the
    // secret: they wait.
    if waiting.is_empty()
        || !matches!(custodian, CustodianPeer::Local(_))
            && context.current_classes().await.custodian == CustodianClass::Sc3
    {
        return Ok(());
    }
    for message in waiting {
        let held = match accept(context, endpoint, custodian, message).await {
            Ok(held) => {
                tracing::info!(target: "rtk_service", handle = %held.0, "a received secret is in custody");
                Some(held)
            }
            // Evidence or a peer that is not there now may be there at the next round.
            Err(error) if waits(&error.outcome()) => {
                tracing::info!(target: "rtk_service", %error, "a received secret waits");
                continue;
            }
            Err(error) => {
                tracing::warn!(target: "rtk_service", %error, "a received secret was refused");
                None
            }
        };
        sdk.secret_handed_over(message, held)
            .await
            .map_err(domain)?;
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
    }
    Ok(())
}

/// Read what `message` says of its handle, and whether it is for this device to take in. A newer
/// generation from the creator ends the one held here, also where this device is left out of it:
/// that value is out of use from then on (§7.11 "rotate").
async fn note(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    message: MessageRef,
) -> Result<bool> {
    let notice = endpoint
        .endpoint()
        .secret_notice(message)
        .await
        .map_err(domain)?;
    let bundle = PolicyBundle::decode(&notice.policy).map_err(domain)?;
    let policy = &bundle.policy;
    if policy.creator != endpoint.principal() && crate::secret_sharing::with_others().is_err() {
        if notice.sealed_here {
            secret_state::decline(&context.state_dir, policy.handle)?;
        }
        return Ok(false);
    }
    if policy.creator == notice.sender && bundle.relays.is_empty() {
        let _write = secret_state::lock(policy.handle).await;
        secret_state::note_generation(
            &context.state_dir,
            policy.handle,
            policy.creator,
            policy.generation,
        )?;
        if !notice.sealed_here
            && let Some(mut held) = secret_state::load_received(&context.state_dir, policy.handle)?
            && held.policy.creator == policy.creator
            && policy.generation > held.policy.generation
        {
            held.ended = true;
            held.payload = None;
            secret_state::save_received(&context.state_dir, &held)?;
        }
    }
    Ok(notice.sealed_here)
}

/// Verify one received secret as far as an endpoint can and hand it to the custodian.
async fn accept(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    message: MessageRef,
) -> Result<(SecretHandleId, Generation, PrincipalId)> {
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
    let payload = found
        .map_err(|error: rtk_sdk::SdkError| refused(error, "received secret"))?
        .into_payload();
    let bundle = PolicyBundle::decode(&payload.policy).map_err(domain)?;
    let policy = bundle.policy.clone();
    let source = endpoint.kt_reader().await.ok();
    let source = source.as_ref();
    let authority = bundle
        .authority
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::SignatureInvalid, "no creator's statement"))?;
    let stated = &authority.statement;
    if stated.creator != policy.creator || stated.handle != policy.handle {
        return Err(Error::refused(
            Outcome::SignatureInvalid,
            "the creator's statement is of another secret",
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
    // Its revocation is published in the space it was created in. Somebody who is not there would
    // use it on after it was revoked.
    sdk.require_secret_standing(stated.space, policy.handle, policy.creator)
        .await
        .map_err(|error| refused(error, "the secret's standing"))?;
    let uses = policy
        .uses
        .iter()
        .map(|clause| (clause.name.clone(), clause.class))
        .collect();
    let sender = sdk
        .secret_accepted_from(message, stated.space, policy.handle, policy.creator, uses)
        .await
        .map_err(|error| refused(error, "consent to the secret"))?;
    let relayers = secret_state::relayers(&payload)?;
    let original = sender == *relayers.last().unwrap_or(&policy.creator);
    // The statement keys of every other custodian its policies name: relayers signed the chain,
    // and fellow recipients sign the reservations of a sequenced budget.
    let mut relay_signers = Vec::new();
    for named in bundle
        .root
        .iter()
        .chain(bundle.relays.iter().map(|relay| &relay.statement.child))
        .chain([&policy])
        .flat_map(|policy| &policy.recipients)
    {
        let named_key = rtk_crypto::X25519Public::from_bytes(named.custodian.0);
        let signs = policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced
            || bundle
                .relays
                .iter()
                .any(|relay| relay.statement.source == named.custodian);
        if own.contains(&named_key)
            || !signs
            || relay_signers.iter().any(|(held, _)| *held == named_key)
        {
            continue;
        }
        let signer = sdk
            .custodian_statement_key(named.principal, named_key, source)
            .await
            .map_err(|error| refused(error, "a custodian the policy names"))?;
        relay_signers.push((named_key, signer));
    }
    let (activation, grants) = confirmed(endpoint, &bundle, source).await?;
    let (handle, generation, creator) = (policy.handle, policy.generation, policy.creator);
    let _write = secret_state::lock(handle).await;
    // What this device created it holds as its creator, whoever posts a copy.
    match secret_state::load(&context.state_dir, handle) {
        Err(error) if error.outcome() == Outcome::NotFound => {}
        Err(error) => return Err(error),
        Ok(_) => {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this device created the secret",
            ));
        }
    }
    if secret_state::is_replaced(&context.state_dir, handle, creator, generation)? {
        return Err(Error::refused(
            Outcome::EpochStale,
            "its creator sent a newer generation",
        ));
    }
    let keys = endpoint.policy_keys(true).await?;
    let held = secret_state::load_received(&context.state_dir, handle)?;
    // Another copy of a share that is in custody changes nothing, unless it is the message whose
    // burn counts and the first one was not.
    // What is over stays over, whoever posts it again.
    if let Some(held) = &held
        && held.accepted
        && (held.policy == policy && (held.original || !original)
            || held.ended && policy.generation <= held.policy.generation)
    {
        return Ok((handle, held.policy.generation, held.policy.creator));
    }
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
        space: stated.space,
        sequencer: Some(sdk.secret_sequencer_key()),
        twin_of: None,
        origin: stated.origin,
        relay_signers,
        activation,
        recipient_root: root,
    };
    let mut received = Received {
        space: stated.space,
        message,
        original,
        accepted: false,
        device: stated.device,
        policy,
        payload: Some(payload.clone()),
        facts: facts.clone(),
        grants,
        issuer,
        ended: false,
    };
    let new = held.is_none();
    if !held.is_some_and(|held| held.accepted) {
        secret_state::save_received(&context.state_dir, &received)?;
    }
    // A custodian that runs as this user takes a secret in for a use from a confined cell alone
    // (`rtk run`), and is handed it then, as for one created on this device (§17.5).
    let at_first_use =
        creator == endpoint.principal() && matches!(custodian, CustodianPeer::Local(_));
    if !at_first_use {
        match custodian.gate(GateCall::Accept { payload, facts }).await? {
            GateAnswer::Accepted(_) => {}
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
    secret_state::save_received(&context.state_dir, &received)?;
    Ok((handle, generation, creator))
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

/// Read the revocation feed, where a received secret still counts on it.
async fn refresh(context: &DispatchContext, endpoint: &EndpointRuntime) -> Result<()> {
    if secret_state::all_received(&context.state_dir)?
        .iter()
        .all(|received| received.ended)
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

/// Carry the end of every secret to where it is held: a revoked one performs no further use, a
/// burned message's envelope is deleted (§7.11 "Revoke and burn"). One that cannot be ended now
/// holds up no other.
async fn end(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
) -> Result<()> {
    let mut failed = Ok(());
    for created in secret_state::all_created(&context.state_dir)? {
        if let Err(error) = end_created(context, endpoint, custodian, &created).await {
            failed = Err(error);
        }
    }
    for received in secret_state::all_received(&context.state_dir)? {
        if let Err(error) = end_received(context, endpoint, custodian, &received).await {
            failed = Err(error);
        }
    }
    failed
}

/// Tell a custodian again of what is over, where it holds it as if it were not: one restored from
/// a backup made before the end does (§7.11 "Backups").
async fn remind(context: &DispatchContext, custodian: &CustodianPeer) -> Result<()> {
    let mut over: Vec<_> = secret_state::all_created(&context.state_dir)?
        .into_iter()
        .filter(|record| record.ended)
        .map(|record| record.policy.handle)
        .collect();
    for held in secret_state::all_received(&context.state_dir)? {
        // A generation that a newer one replaced is over for this daemon alone: told of it, the
        // custodian would refuse the newer one as well.
        if held.ended
            && !secret_state::is_replaced(
                &context.state_dir,
                held.policy.handle,
                held.policy.creator,
                held.policy.generation,
            )?
        {
            over.push(held.policy.handle);
        }
    }
    let mut failed = Ok(());
    for handle in over {
        let told = async {
            match custodian.gate(GateCall::Explain { handle }).await? {
                GateAnswer::Explained(held) if !held.revoked && !held.burned => {
                    end_in_custody(custodian, GateCall::Revoke { handle }).await
                }
                _ => Ok(()),
            }
        };
        if let Err(error) = told.await {
            failed = Err(error);
        }
    }
    failed
}

async fn end_in_custody(custodian: &CustodianPeer, call: GateCall) -> Result<()> {
    match custodian.gate(call).await? {
        GateAnswer::Done | GateAnswer::Refused(Outcome::NotFound) => Ok(()),
        GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "custodian revocation")),
        _ => Err(Error::malformed("custodian revocation reply")),
    }
}

/// Carry what the creator took back to the space's journal: a secret it revoked, or whose message
/// it burned. Its copies hang on other messages, a relayed share on its relayer's and this
/// device's own custody on none, so the burn too revokes the handle, which every holder follows.
async fn end_created(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    created: &secret_state::Record,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    let handle = created.policy.handle;
    if created.ended {
        return Ok(());
    }
    // It has no message to burn until the broker sequenced it.
    let message = match created.outbox {
        Some(outbox) => sdk.sent_ref(outbox).await.ok(),
        None => None,
    };
    let burned = match message {
        Some(message) => sdk.secret_burned(message).await.map_err(domain)?,
        None => false,
    };
    if !burned && !created.revoking {
        return Ok(());
    }
    let _write = secret_state::lock(handle).await;
    end_in_custody(
        custodian,
        if burned {
            GateCall::Burn { handle }
        } else {
            GateCall::Revoke { handle }
        },
    )
    .await?;
    // The broker takes it from any device of a principal on its roster, so it is always asked,
    // also when this device is on its way out. Only its refusal, once nobody of this principal is
    // in the space, means that every holder ended the secret by itself.
    let published = async {
        endpoint
            .sequencer()
            .await?
            .revoke_secret(created.space, handle)
            .await
            .map_err(domain)
    }
    .await;
    if let Err(error) = published {
        let out = matches!(error.outcome(), Outcome::PolicyDenied | Outcome::NotFound)
            && sdk
                .secret_standing(created.space, handle, created.policy.creator)
                .await
                .map_err(domain)?
                == SecretStanding::Ended;
        if !out {
            return Err(error);
        }
    }
    let mut held = secret_state::load(&context.state_dir, handle)?;
    if held.outbox == created.outbox {
        held.ended = true;
        held.payload = None;
        secret_state::save(&context.state_dir, &held)?;
    }
    Ok(())
}

async fn end_received(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    received: &Received,
) -> Result<()> {
    if received.ended {
        return Ok(());
    }
    let sdk = endpoint.endpoint();
    let handle = received.policy.handle;
    // A copy somebody else posted is theirs to burn, and ends nothing.
    let burned = received.original && sdk.secret_burned(received.message).await.map_err(domain)?;
    let revoked = sdk
        .secret_standing(received.space, handle, received.policy.creator)
        .await
        .map_err(domain)?
        == SecretStanding::Ended;
    if !burned && !revoked {
        return Ok(());
    }
    let _write = secret_state::lock(handle).await;
    end_in_custody(
        custodian,
        if burned {
            GateCall::Burn { handle }
        } else {
            GateCall::Revoke { handle }
        },
    )
    .await?;
    if let Some(mut held) = secret_state::load_received(&context.state_dir, handle)?
        && held.message == received.message
    {
        held.ended = true;
        held.payload = None;
        secret_state::save_received(&context.state_dir, &held)?;
    }
    Ok(())
}
