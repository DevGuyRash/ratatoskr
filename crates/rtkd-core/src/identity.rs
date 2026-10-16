//! The principal identity lifecycle at the daemon (§4.3, §4.5, §4.6, §7.6, §12.9).
//!
//! The daemon keeps its principal's identity journal current and, when it holds the principal's
//! org identity-authority key (a local deployment is its own org), publishes the result in KT:
//! the controller set an objection window matured into, a linked or removed device, an
//! installed external-key binding. Identity proposals complete here once their ceremony is
//! confirmed, and the out-of-band device-link steps of `enroll` run here.

use crate::api::{completed, reported};
use crate::{Error, Result, endpoint::EndpointRuntime, ops::domain};
use rtk_api::OperationId;
use rtk_api::dto::{EnrollLink, EnrollmentResult, Rce};
use rtk_broker::wire::{KtCurrent, KtPublication, KtPublish, KtPublished, KtRead, kt_entry_digest};
use rtk_crypto::{KeyStore, SigningKey};
use rtk_proto::Signed;
use rtk_sdk::{BrokerClient, ControllerWrite, Endpoint, IdentityOutcome, LinkProposal};
use rtk_types::{Outcome, ProposalId};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// The daemon key that signs its local org's identity-authority statements.
const AUTHORITY_KEY: &str = "daemon-identity-authority";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// How often a running daemon reads its principal's identity journal and publishes the result.
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// The org identity-authority key this daemon holds, if it holds one.
fn authority_key(runtime: &EndpointRuntime) -> Result<Option<SigningKey>> {
    match runtime.identity_keys() {
        Ok(keys) => keys.signing_key(AUTHORITY_KEY).map_err(domain),
        // A runtime assembled around an SDK endpoint holds no daemon keys.
        Err(_) => Ok(None),
    }
}

/// Bring this daemon's principal identity current: read its identity journal from the
/// sequencer and, holding the org's identity-authority key, publish the principal's state in
/// KT. Returns the publication, if one was made.
pub async fn maintain(runtime: &EndpointRuntime) -> Result<Option<KtPublished>> {
    let client = runtime.sequencer().await?;
    let authority = authority_key(runtime)?;
    maintain_with(runtime.endpoint(), &client, authority.as_ref()).await
}

/// [`maintain`] for an endpoint, its sequencer session and the identity-authority key it holds.
/// A key that does not certify the principal's credential publishes nothing: another org's
/// identity authority publishes that principal.
pub async fn maintain_with(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: Option<&SigningKey>,
) -> Result<Option<KtPublished>> {
    endpoint.sync_identity(client).await.map_err(domain)?;
    let Some(authority) = authority else {
        return Ok(None);
    };
    let identity = endpoint.identity().await.map_err(domain)?;
    if identity.authority.key != authority.verifying_key() {
        return Ok(None);
    }
    let principal = identity.certificate.statement.principal;
    let current: KtCurrent = client
        .request(&KtRead { principal }, REQUEST_TIMEOUT)
        .await
        .map_err(domain)?;
    let previous = current
        .entry
        .as_ref()
        .map(kt_entry_digest)
        .transpose()
        .map_err(domain)?;
    let Some(entry) = endpoint
        .kt_entry(current.entry, current.size)
        .await
        .map_err(domain)?
    else {
        return Ok(None);
    };
    let publication = Signed::sign(
        KtPublication {
            org: identity.credential.statement.org,
            entry,
            previous,
            issued_at: endpoint.now(),
        },
        authority,
    )
    .map_err(domain)?;
    let published = client
        .request(&KtPublish { publication }, REQUEST_TIMEOUT)
        .await
        .map_err(domain)?;
    Ok(Some(published))
}

/// Run [`maintain`] every [`MAINTENANCE_INTERVAL`] until `stop` is cancelled. A round that
/// cannot reach the sequencer is retried at the next one.
pub async fn run_maintenance(runtime: Arc<EndpointRuntime>, stop: CancellationToken) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(MAINTENANCE_INTERVAL) => {}
        }
        // Nothing is lost by a failed round: the journal and KT are read afresh next time.
        let _ = maintain(&runtime).await;
    }
}

/// Complete a confirmed identity proposal and publish what it changed.
pub(crate) async fn confirm(
    runtime: &EndpointRuntime,
    proposal: ProposalId,
    confirmation: Signed<rtk_proto::CeremonyConfirmation>,
) -> Result<Value> {
    let client = runtime.sequencer().await?;
    let outcome = runtime
        .endpoint()
        .confirm_identity(&client, proposal, confirmation)
        .await
        .map_err(domain)?;
    // Publish the grown or shrunk device set, or the binding, at once; a failed publication is
    // retried by the next maintenance round, so it does not undo the completed decision.
    let _ = maintain(runtime).await;
    match outcome {
        IdentityOutcome::Bound(ControllerWrite::Pending(change)) => reported(
            OperationId::Confirm,
            Outcome::DurablyQueued,
            Some(rtk_sdk::proposal_id(&change.digest)),
            Some("PRD §12.9: the binding takes effect after its objection window"),
        ),
        IdentityOutcome::Bound(ControllerWrite::Vetoed | ControllerWrite::Contested) => {
            reported(OperationId::Confirm, Outcome::PolicyDenied, None, None)
        }
        IdentityOutcome::Linked(_)
        | IdentityOutcome::Recovered { .. }
        | IdentityOutcome::Bound(ControllerWrite::Applied)
        | IdentityOutcome::Revoked => {
            reported(OperationId::Confirm, Outcome::DurablyQueued, None, None)
        }
    }
}

fn result(runtime: &EndpointRuntime) -> EnrollmentResult {
    EnrollmentResult {
        proposal: None,
        device: runtime.device(),
        credential: None,
        invitation: None,
        offer: None,
        code: None,
        approval: None,
    }
}

fn artifact<T: serde::Serialize + serde::de::DeserializeOwned>(
    value: &T,
    name: &'static str,
) -> Result<Rce<T>> {
    Rce::new(value).map_err(|_| Error::malformed(name))
}

/// One step of an out-of-band device link (§4.3).
pub(crate) async fn enroll_link(
    runtime: &EndpointRuntime,
    shutdown: &CancellationToken,
    link: EnrollLink,
) -> Result<Value> {
    let endpoint = runtime.endpoint();
    let operation = OperationId::Enroll;
    match link {
        EnrollLink::Invite => {
            let invitation = endpoint.link_invitation().await.map_err(domain)?;
            completed(
                operation,
                EnrollmentResult {
                    invitation: Some(artifact(&invitation, "link invitation")?),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::Offer { invitation } => {
            let invitation = invitation
                .decode()
                .map_err(|_| Error::malformed("link invitation"))?;
            let (offer, code) = endpoint.link_offer(invitation).await.map_err(domain)?;
            completed(
                operation,
                EnrollmentResult {
                    offer: Some(artifact(&offer, "link offer")?),
                    code: Some(code),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::Approve { invitation, offer } => {
            let invitation = invitation
                .decode()
                .map_err(|_| Error::malformed("link invitation"))?;
            let offer = offer.decode().map_err(|_| Error::malformed("link offer"))?;
            match endpoint
                .propose_link(invitation, offer)
                .await
                .map_err(domain)?
            {
                LinkProposal::Pending(proposal) => reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal),
                    Some("PRD §4.3: compare the device-linking code in a separated ceremony"),
                ),
                LinkProposal::Approved(approval) => completed(
                    operation,
                    EnrollmentResult {
                        approval: Some(artifact(&*approval, "link approval")?),
                        ..result(runtime)
                    },
                ),
            }
        }
        EnrollLink::Install { approval } => {
            let approval = approval
                .decode()
                .map_err(|_| Error::malformed("link approval"))?;
            let identity = endpoint.install_link(approval).await.map_err(domain)?;
            // The running daemon was assembled around its first identity; it stops so that its
            // next start serves the linked one.
            shutdown.cancel();
            completed(
                operation,
                EnrollmentResult {
                    credential: Some(artifact(&identity.credential, "credential")?),
                    ..result(runtime)
                },
            )
        }
    }
}

/// Veto a pending controller change or open recovery event: as this device, or with the
/// recovery signer's veto a native recovery client signed (§4.6, §12.9).
pub(crate) async fn veto(
    runtime: &EndpointRuntime,
    proposal: ProposalId,
    recovery: Option<Rce<Signed<rtk_identity::RecoveryControllerVeto>>>,
) -> Result<Value> {
    let operation = OperationId::IdentityVeto;
    let client = runtime.sequencer().await?;
    let endpoint = runtime.endpoint();
    endpoint.sync_identity(&client).await.map_err(domain)?;
    match recovery {
        None => endpoint
            .veto_as_device(&client, proposal)
            .await
            .map_err(domain)?,
        Some(veto) => {
            let veto = veto
                .decode()
                .map_err(|_| Error::malformed("recovery veto"))?;
            if rtk_sdk::proposal_id(&veto.statement.change) != proposal {
                return reported(operation, Outcome::Malformed, None, Some("veto target"));
            }
            endpoint
                .submit_identity_record(&client, rtk_identity::IdentityRecord::RecoveryVeto(veto))
                .await
                .map_err(domain)?;
        }
    }
    reported(operation, Outcome::DurablyQueued, None, None)
}

/// The controller-key vetoes in this principal's identity journal, for `explain`.
pub(crate) async fn controller_vetoes(
    endpoint: &Endpoint,
) -> Result<Vec<Rce<rtk_proto::SignedControllerStatement>>> {
    endpoint
        .controller_veto_records()
        .await
        .map_err(domain)?
        .iter()
        .map(|veto| artifact(veto, "controller veto"))
        .collect()
}

/// This principal's controller keys with a declared `compromised-since` time, for `explain`.
pub(crate) async fn suspect_ranges(endpoint: &Endpoint) -> Result<Vec<rtk_api::dto::SuspectRange>> {
    Ok(endpoint
        .controller_suspect_ranges()
        .await
        .map_err(domain)?
        .into_iter()
        .map(|(key, start)| rtk_api::dto::SuspectRange {
            key: key.into(),
            start,
            end: None,
        })
        .collect())
}

/// What a revoked external key's declared compromise left behind (§4.7, §4.11): each statement
/// it signed inside its suspect range, for `explain revocation`. Other revocations list none.
pub(crate) async fn suspect_range_actions(
    endpoint: &Endpoint,
    target: &rtk_proto::RevocationTarget,
) -> Result<Vec<String>> {
    let rtk_proto::RevocationTarget::ExternalBinding { principal, key } = target else {
        return Ok(Vec::new());
    };
    if endpoint
        .identity()
        .await
        .map_err(domain)?
        .certificate
        .statement
        .principal
        != *principal
    {
        return Ok(Vec::new());
    }
    Ok(endpoint
        .suspect_actions_of(*key)
        .await
        .map_err(domain)?
        .into_iter()
        .map(|action| {
            format!(
                "proposal {} sequenced at {} (compromised since {}): {}",
                action.proposal,
                action.sequenced_at.as_millis(),
                action.compromised_since.as_millis(),
                match action.remedy {
                    rtk_explain::explain::SuspectRemedy::RevertControllerSet => {
                        "the controller set returned to its version before the range"
                    }
                    rtk_explain::explain::SuspectRemedy::NarrowAuthority => {
                        "the consent manifest returned to its version before the range"
                    }
                    rtk_explain::explain::SuspectRemedy::Quarantine => {
                        "already acted on; it cannot be undone"
                    }
                }
            )
        })
        .collect())
}
