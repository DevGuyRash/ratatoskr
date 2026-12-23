//! Receiving a secret sealed to this device's custodian (PRD §7.11 S1 and S2 sequences, "Import
//! from another device", §4.7): what the endpoint checks before the custodian is handed the
//! message, and what ends it there again.
//!
//! The endpoint supplies only what identity and KT say: whose the policy issuer is, the statement
//! keys of the custodians the policies name, and who confirmed the activation. The custodian
//! verifies every signature those keys made and opens the envelope; no value reaches this
//! process. The recipient's own token issuer is made here and pinned with the acceptance.
use crate::custody::CustodianPeer;
use crate::endpoint::EndpointRuntime;
use crate::ops::{DispatchContext, domain};
use crate::secret_state::{self, Received};
use crate::{Error, Result};
use rtk_custodian::PolicyBundle;
use rtk_custodian::protocol::{AcceptFacts, DeviceActivation, GateAnswer, GateCall, GrantFacts};
use rtk_types::{CustodianClass, Generation, HasOutcome, MessageRef, Outcome, SecretHandleId};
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
    if waiting.is_empty()
        || !matches!(custodian, CustodianPeer::Local(_))
            && context.current_classes().await.custodian == CustodianClass::Sc3
    {
        return Ok(());
    }
    for message in waiting {
        let held = match accept(context, endpoint, custodian, message).await {
            Ok((handle, generation)) => {
                tracing::info!(target: "rtk_service", %handle, "a received secret is in custody");
                Some((handle, generation))
            }
            // Evidence or a peer that is not there now may be there at the next round.
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::PolicyInputStale
                        | Outcome::TargetUnavailable
                        | Outcome::TimedOut
                        | Outcome::Overloaded
                        | Outcome::OutcomeUnknown { .. }
                ) =>
            {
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

/// Verify one received secret as far as an endpoint can and hand it to the custodian.
async fn accept(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    message: MessageRef,
) -> Result<(SecretHandleId, Generation)> {
    let sdk = endpoint.endpoint();
    let refused = |error: rtk_sdk::SdkError, what| Error::refused(error.outcome(), what);
    endpoint
        .sequencer()
        .await?
        .refresh_authority()
        .await
        .map_err(domain)?;
    let identity = custodian.describe().await?.identity;
    let key = identity.custodian_key;
    let payload = sdk
        .secret_for_custodian(message, key)
        .await
        .map_err(|error| refused(error, "received secret"))?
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
    sdk.check_secret_authority(authority, source)
        .await
        .map_err(|error| refused(error, "the secret's creator"))?;
    if sdk.secret_is_revoked(policy.handle).await.map_err(domain)? {
        return Err(Error::refused(
            Outcome::SecretUseDenied { reason: None },
            "the secret is revoked",
        ));
    }
    // A shared count is spent in the space it was made in; anywhere else this custodian could
    // never win a use (§7.11 `sequenced`).
    if policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced
        && stated.space != message.space
    {
        return Err(Error::refused(
            Outcome::SecretBudgetUnreachable,
            "the secret's spend register is in another space",
        ));
    }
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
        // A policy still names this custodian by a key it rotated away from.
        let own = named_key == key || identity.earlier.contains(&named_key);
        if own || !signs || relay_signers.iter().any(|(held, _)| *held == named_key) {
            continue;
        }
        let signer = sdk
            .custodian_statement_key(named.principal, named_key, source)
            .await
            .map_err(|error| refused(error, "a custodian the policy names"))?;
        relay_signers.push((named_key, signer));
    }
    let (activation, grants) = confirmed(endpoint, &bundle, source).await?;
    let (handle, generation) = (policy.handle, policy.generation);
    let _write = secret_state::lock(handle).await;
    let keys = endpoint.policy_keys(true).await?;
    // A rotation keeps the issuer this recipient already uses for the handle.
    let held = secret_state::load_received(&context.state_dir, handle)?;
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
        sequencer: Some(sdk.secret_sequencer_key()),
        twin_of: None,
        origin: stated.origin,
        relay_signers,
        activation,
        recipient_root: root,
    };
    match custodian
        .gate(GateCall::Accept {
            payload: payload.clone(),
            facts: facts.clone(),
        })
        .await?
    {
        GateAnswer::Accepted(_) => {}
        GateAnswer::Refused(outcome) => {
            return Err(Error::refused(outcome, "this device's custodian"));
        }
        _ => return Err(Error::malformed("custodian acceptance reply")),
    }
    secret_state::save_received(
        &context.state_dir,
        &Received {
            space: message.space,
            message,
            device: stated.device,
            policy,
            payload,
            facts,
            grants,
            issuer,
            ended: false,
        },
    )?;
    Ok((handle, generation))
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

/// Carry the end of a received secret to its custodian: a revoked handle performs no further use
/// there, and a burned message's envelope is deleted (§7.11 "Revoke and burn").
async fn end(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    for received in secret_state::all_received(&context.state_dir)? {
        if received.ended {
            continue;
        }
        let handle = received.policy.handle;
        let burned = sdk.secret_burned(received.message).await.map_err(domain)?;
        let revoked = sdk.secret_is_revoked(handle).await.map_err(domain)?;
        if !burned && !revoked {
            continue;
        }
        let _write = secret_state::lock(handle).await;
        let call = if burned {
            GateCall::Burn { handle }
        } else {
            GateCall::Revoke { handle }
        };
        match custodian.gate(call).await? {
            GateAnswer::Done | GateAnswer::Refused(Outcome::NotFound) => {}
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "custodian revocation"));
            }
            _ => return Err(Error::malformed("custodian revocation reply")),
        }
        if let Some(mut held) = secret_state::load_received(&context.state_dir, handle)?
            && held.message == received.message
        {
            held.ended = true;
            secret_state::save_received(&context.state_dir, &held)?;
        }
    }
    Ok(())
}
