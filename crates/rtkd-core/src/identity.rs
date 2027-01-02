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
use rtk_api::dto::{EnrollLink, EnrollmentResult, Rce, TicketPrincipal};
use rtk_broker::wire::{
    AuthorityAccess, IdentityAuthorityAccess, KtCurrent, KtPublication, KtPublish, KtPublished,
    KtRead, kt_entry_digest,
};
use rtk_crypto::{FileKeyStore, KeyStore, SigningKey};
use rtk_env::log::{Step, note};
use rtk_proto::Signed;
use rtk_sdk::{
    BrokerClient, ControllerWrite, Endpoint, IdentityOutcome, LinkProposal, TicketHandoff,
    TicketPresented,
};
use rtk_types::{HasOutcome, Outcome, ProposalId};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// A step of a round whose failure holds up nothing else: the next round takes it again.
macro_rules! later {
    ($step:expr, $what:literal) => {
        if let Err(error) = $step {
            note!(
                Warn,
                Step::Maintenance,
                $what,
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
    };
}

/// Choose the public home number once, before approving the ID or issuing its first ticket.
pub(crate) fn new_principal(org: rtk_types::OrgId) -> Result<(rtk_types::PrincipalId, [u8; 16])> {
    let mut nonce = [0; 16];
    rand_core::RngCore::try_fill_bytes(&mut rtk_crypto::OsRng, &mut nonce)
        .map_err(|_| Error::refused(Outcome::Failed, "principal identity entropy"))?;
    Ok((
        rtk_proto::PrincipalCredential::id_for_home(org, nonce),
        nonce,
    ))
}

/// The daemon key that signs its local org's identity-authority statements.
const AUTHORITY_KEY: &str = "daemon-identity-authority";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// How often a running daemon reads its principal's identity journal and publishes the result.
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);
/// How long after start the first round runs, once the broker session had time to attach.
const FIRST_MAINTENANCE: Duration = Duration::from_secs(5);
/// How long a round of maintenance may keep the answer to a decision waiting.
const AFTER_DECISION: Duration = Duration::from_secs(20);

/// The adopted WebAuthn verifier for the relying party this daemon is configured with (§4.2,
/// §4.11): a human's first device enrolls only with a passkey assertion it verifies, made with
/// user verification over the enrollment's challenge, and a passkey bound to a controller role
/// signs only with assertions it verifies over the digest of each statement.
pub(crate) struct PasskeyVerifier(pub(crate) rtk_crypto::WebAuthnRelyingParty);

impl rtk_identity::WebAuthnVerifier for PasskeyVerifier {
    fn verify(
        &self,
        credential_id: &[u8],
        cose_key: &[u8],
        challenge: [u8; 32],
        authenticator_data: &[u8],
        client_data_json: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), rtk_identity::IdentityError> {
        self.0
            .verify_assertion(
                credential_id,
                cose_key,
                &challenge,
                authenticator_data,
                client_data_json,
                signature,
            )
            .map_err(|_| rtk_identity::IdentityError::SignatureInvalid)
    }
}

/// Verify passkey assertions for `relying_party` at `endpoint` (§4.2, §4.11): the configured
/// WebAuthn relying party.
pub fn install_webauthn(
    endpoint: &Endpoint,
    relying_party: rtk_crypto::WebAuthnRelyingParty,
) -> Result<()> {
    endpoint
        .set_webauthn_verifier(Arc::new(PasskeyVerifier(relying_party)))
        .map_err(domain)
}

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
    maintain_endpoint(runtime, true).await
}

async fn maintain_endpoint(
    runtime: &EndpointRuntime,
    members: bool,
) -> Result<Option<KtPublished>> {
    let client = runtime.sequencer().await?;
    let before = runtime.endpoint().device_state().await.map_err(domain)?;
    // First, because everything below is checked under the org's root as it is now.
    if let Err(error) = runtime.sync_roots(&client).await {
        note!(
            Warn,
            Step::Admission,
            "the org's root was not read; this round goes on with the one held",
            outcome = error.outcome()
        );
    }
    let authority = authority_key(runtime)?;
    // A custodian that cannot be described now keeps what KT says of it.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows,
        feature = "remote-custodian"
    ))]
    let custodian = match runtime.separated_custodian() {
        Some(custodian) => custodian
            .certify(runtime.endpoint())
            .await
            .inspect_err(
                |error| note!(Warn, Step::Custodian, "this device's custodian could not be described; what the key log says of it stays", outcome = error.outcome()),
            )
            .ok()
            .map(|()| custodian),
        None => None,
    };
    if let Err(error) = state_custody(runtime, &client).await {
        note!(
            Warn,
            Step::Journal,
            "where this device stands was not journaled",
            outcome = error.outcome()
        );
    }
    // Before the round, which journals what this signs and removes the device from the spaces.
    if let Err(error) = crate::identity_authority::resume_removals(runtime).await {
        note!(
            Warn,
            Step::Admission,
            "cut-off removals were not looked for",
            outcome = error.outcome()
        );
    }
    if let Err(error) = resume_expulsions(runtime).await {
        note!(
            Warn,
            Step::Admission,
            "cut-off expulsions were not finished",
            outcome = error.outcome()
        );
    }
    // Before the authority goes through those it certified: whom it enrolled and forgot, because it
    // was put back from a copy (§19), is one of them again.
    if authority.is_some()
        && let Err(error) = meet_logged(runtime, &client).await
    {
        note!(
            Warn,
            Step::Admission,
            "members enrolled after the copy was made were not looked for",
            outcome = error.outcome()
        );
    }
    let published =
        maintain_session(runtime.endpoint(), &client, authority.as_ref(), members).await;
    // A space that could not be told of a new local name hears it once something can be sent there.
    if let Err(error) = runtime.endpoint().tell_local_renames().await {
        note!(
            Debug,
            Step::Client,
            "spaces were not told of a new name",
            outcome = error.outcome()
        );
    }
    // Each member learns renames from the home log, without telling the issuer which
    // spaces they share. The same bounded refresh serves bridge member lookups.
    if let Ok(spaces) = runtime.endpoint().spaces().await
        && let Ok(source) = runtime.kt_reader().await
    {
        later!(
            runtime
                .endpoint()
                .keep_member_lookups_with(&source, &spaces, Some(runtime.state_directory()))
                .await,
            "what the log shows of members was not kept"
        );
    }
    // Where a recovered device removed this one, the broker still says so, and until when this one
    // can object. `rtk daemon status` and every other command then tell the person.
    if let Err(error) = &published
        && crate::appeal::may_be_removed(&error.outcome())
        && let Err(error) = crate::appeal::read(runtime).await
    {
        note!(
            Debug,
            Step::Admission,
            "the broker knows of no recovery to object to",
            outcome = error.outcome()
        );
    }
    // What was learned moves this device's rollback counter (§4.6), which the broker keeps.
    let after = runtime.endpoint().device_state().await.map_err(domain)?;
    if after.statement.generation != before.statement.generation {
        client.register_endpoint_state().await.map_err(domain)?;
    }
    // The class waits for what KT holds, whoever publishes this principal's entry.
    let mut custodian_published = true;
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows,
        feature = "remote-custodian"
    ))]
    if let Some(custodian) = custodian {
        let carried = runtime
            .endpoint()
            .custodian_in_log(&client)
            .await
            .map_err(domain)?;
        custodian.publication(carried);
        custodian_published = carried;
    }
    // An organization's authority that enrolled this device is asked for the declaration at once: it
    // reads the journal in rounds of its own.
    let certified_by = runtime
        .endpoint()
        .identity()
        .await
        .ok()
        .map(|identity| identity.authority.key);
    let own_authority = authority.is_some_and(|key| certified_by == Some(key.verifying_key()));
    if !own_authority
        && runtime.enrollment().is_ok()
        && let Err(error) =
            crate::roles::enrollment::declaration(runtime, &client, custodian_published).await
    {
        note!(
            Warn,
            Step::Enrollment,
            "the organization did not declare this device",
            outcome = error.outcome()
        );
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if custodian_published
        && let Some(peer) = runtime.installed_custodian()
        && peer.checks_keys()
        && let Err(error) = crate::custody::CustodianPeer::Service(peer.clone())
            .provision(runtime)
            .await
    {
        note!(
            Debug,
            Step::Custodian,
            "custodian rotation awaits the certifying device's declaration",
            outcome = error.outcome()
        );
    }
    if !own_authority {
        register_recovery(runtime).await;
    }
    published
}

async fn meet_logged(runtime: &EndpointRuntime, client: &BrokerClient) -> Result<()> {
    let missing = runtime
        .endpoint()
        .meet_logged(client, &runtime.kt_reader().await?)
        .await
        .map_err(domain)?;
    if missing > 0 {
        note!(
            Info,
            Step::Admission,
            "members enrolled after the copy was made did not show themselves yet",
            missing
        );
    }
    Ok(())
}

pub(crate) async fn require_recorded_code(runtime: &EndpointRuntime) -> Result<()> {
    let client = runtime.sequencer().await?;
    let endpoint = runtime.endpoint();
    if endpoint.journal_first_code(&client).await.map_err(domain)?
        && endpoint
            .recovery_code_recorded()
            .await
            .map_err(domain)?
            .is_some()
    {
        return crate::roles::enrollment::require_registration(runtime).await;
    }
    Err(Error::refused(
        Outcome::PolicyInputStale,
        "Check the identity journal and recovery alerts before retrying the code handoff.",
    ))
}

/// Name this device's recovery signer to an authority that is not this daemon, if it has one to
/// name; the next round tries again.
pub(crate) async fn register_recovery(runtime: &EndpointRuntime) {
    if runtime.enrollment().is_ok()
        && let Err(error) = crate::roles::enrollment::register_recovery(runtime).await
        && error.outcome() != Outcome::NotFound
    {
        note!(
            Warn,
            Step::Enrollment,
            "the organization does not know this principal's recovery signer yet",
            outcome = error.outcome()
        );
    }
}

/// Journal where this device stands (§12.6, §12.9): the machine it runs on, the classes it gives
/// its agents, the controller keys of its principal's set it holds, and its installed custodian. The principal's
/// identity authority declares the device's class from it, whoever that authority is.
pub(crate) async fn state_custody(runtime: &EndpointRuntime, client: &BrokerClient) -> Result<()> {
    // A runtime assembled around an SDK endpoint knows nothing of the daemon's keys.
    let Ok(store) = runtime.identity_keys() else {
        return Ok(());
    };
    let classes = runtime.device_classes().await;
    let mut keys = Vec::new();
    for name in crate::second_device::CONTROLLER_KEYS {
        keys.extend(store.signing_key(name).map_err(domain)?);
    }
    let endpoint = runtime.endpoint();
    endpoint
        .state_standing(
            client,
            crate::second_device::host_mark(runtime.principal()),
            classes,
            keys,
        )
        .await
        .map_err(domain)?;
    endpoint.state_custodian(client).await.map_err(domain)
}

/// As `principal`'s identity authority: journal the declarations it owes the principal's devices
/// (§12.1, §12.9). Every device of the principal and every member of its spaces reads them there.
/// Whether there were any.
async fn declare(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
    own: bool,
) -> Result<bool> {
    let owed = endpoint
        .owed_postures(principal, authority)
        .await
        .map_err(domain)?;
    let any = !owed.is_empty();
    for record in owed {
        if own {
            endpoint
                .submit_identity_record(client, record)
                .await
                .map_err(domain)?;
        } else {
            let access = authority_access(endpoint, authority, principal).await?;
            endpoint
                .authority_submit(client, access, record)
                .await
                .map_err(domain)?;
        }
    }
    Ok(any)
}

/// Retry unfinished changes before preparing another removal. Each
/// client covers only its installed spaces, independently of home (§18.4).
pub(crate) async fn maintain_memberships(endpoint: &Endpoint, client: &BrokerClient) {
    if let Err(error) = endpoint.finish_native_changes(client).await {
        note!(
            Warn,
            Step::Admission,
            "unanswered changes of spaces were not looked for",
            outcome = error.outcome()
        );
    }
    if let Err(error) = endpoint.remove_departed(client).await {
        note!(
            Warn,
            Step::Admission,
            "revoked members were not looked for",
            outcome = error.outcome()
        );
    }
}

/// [`maintain`] for an endpoint, its sequencer session and the identity-authority key it holds.
/// A key that does not certify the principal's credential publishes nothing: another org's
/// identity authority publishes that principal. A rotated device key is taken into use once KT
/// lists it (§4.5); a rotation this round cannot finish goes on at the next.
pub async fn maintain_with(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: Option<&SigningKey>,
) -> Result<Option<KtPublished>> {
    maintain_session(endpoint, client, authority, true).await
}

async fn maintain_session(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: Option<&SigningKey>,
    members: bool,
) -> Result<Option<KtPublished>> {
    let published = publish_with(endpoint, client, authority, members).await;
    later!(
        endpoint.finish_device_rotation(client).await,
        "a rotation of this device's key is not finished"
    );
    // A space whose state only one member has vouched for to this device is asked for a second
    // (PRD §7.7), so a holder that was away or is silent does not leave it unconfirmed.
    later!(
        endpoint.request_state_confirmations().await,
        "a second confirmation of a space's state was not asked for"
    );
    // And every space is compared with its other members on the space's schedule (§7.7).
    later!(
        endpoint.exchange_comparisons().await,
        "spaces were not compared with their other members"
    );
    // What burned leaves less once every member has signed for it, where a space chose that (§8.6).
    if let Err(error) = endpoint.compact_tombstones().await {
        note!(
            Warn,
            Step::Message,
            "headers of burned messages were not reduced",
            outcome = error.outcome()
        );
    }
    // The sequencer keeps the proofs until every device said that it needs them no more (§8.6).
    later!(
        client.agree_to_compact().await,
        "the sequencer was not told that proofs of burned messages can go"
    );
    // Quiet hours chosen while the broker was away (§11.2).
    later!(
        endpoint.publish_quiet_hours(client).await,
        "quiet hours are not at the broker yet"
    );
    // And what members were shown of them, where that could not change yet (§13.1).
    later!(
        endpoint.refresh_availability().await,
        "what members are shown of this principal's availability was not renewed"
    );
    // A policy that the broker took late, or whose publication was cut off (§12.2).
    later!(
        endpoint.publish_finished_changes(client).await,
        "a finished change of a space's policy is not published yet"
    );
    // Rights that a role, a grant or its expiry changed since the sequencer was last told (§11.3).
    client.align_rights().await;
    published
}

async fn publish_with(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: Option<&SigningKey>,
    members: bool,
) -> Result<Option<KtPublished>> {
    // Publish our own decision first. Even a failed publication leaves
    // existing orders and other members' journals to service.
    let (published, certified) = publish_local(endpoint, client, authority).await;
    let others = async {
        let Some(authority) = authority.filter(|_| certified) else {
            return Ok(());
        };
        for principal in endpoint.unread_without_cards().await.map_err(domain)? {
            let access = authority_access(endpoint, authority, principal).await?;
            if let Err(error) = endpoint.authority_sync(client, access).await {
                note!(
                    Warn,
                    Step::Journal,
                    "removed member journal not read",
                    principal,
                    outcome = error.outcome()
                );
            }
        }
        for other in endpoint
            .certified_principals(authority.verifying_key())
            .await
            .map_err(domain)?
        {
            if let Err(error) = publish_principal(endpoint, client, authority, other, None).await {
                note!(
                    Warn,
                    Step::Admission,
                    "principal not published",
                    principal = other,
                    outcome = error.outcome()
                );
            }
        }
        Result::Ok(())
    };
    let sweep = async {
        if members {
            endpoint.maintain_members(client).await.map_err(domain)?;
        }
        Result::Ok(())
    };
    let (others, swept) = tokio::join!(others, sweep);
    if members && certified {
        // The authority can have advanced a cursor after the member read.
        if let Err(error) = endpoint.remove_departed(client).await {
            note!(
                Warn,
                Step::Admission,
                "revoked members were not looked for after publication",
                outcome = error.outcome()
            );
        }
    }
    let published = published?;
    others?;
    swept?;
    Ok(published)
}

async fn publish_local(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: Option<&SigningKey>,
) -> (Result<Option<KtPublished>>, bool) {
    // A recovered identity opens its objection window as soon as it reaches the sequencer. Until
    // it does, its high-risk rights stay withheld, so a refusal here only delays them; the next
    // round tries again.
    later!(
        endpoint.announce_recovery(client).await,
        "a recovery is not announced; its high-risk rights stay withheld"
    );
    // Its own renewed credential goes there as well (§4.1). One that is refused now, because the
    // principal was revoked, stays unjournaled and changes nothing else.
    if let Err(error) = endpoint.journal_renewal(client).await {
        note!(
            Warn,
            Step::Journal,
            "a renewed credential was not journaled",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
    }
    // The device-set changes this device made go to the principal's journal, where every other
    // device of the principal and the org's identity authority read them. The log follows the
    // journal, so one that is refused holds up this principal's own entry, and nothing else.
    let journaled = endpoint
        .submit_device_set_changes(client)
        .await
        .map_err(domain);
    if let Err(error) = endpoint.sync_identity(client).await {
        return (Err(domain(error)), false);
    }
    let Some(authority) = authority else {
        return (journaled.map(|()| None), false);
    };
    let identity = match endpoint.identity().await {
        Ok(identity) => identity,
        Err(error) => return (Err(domain(error)), false),
    };
    if identity.authority.key != authority.verifying_key() {
        return (journaled.map(|()| None), false);
    }
    let published = match journaled {
        Ok(()) => publish_own(endpoint, client, authority, identity).await,
        Err(error) => Err(error),
    };
    (published, true)
}

/// Publish this daemon's own principal in KT as its org's identity authority. Returns the
/// publication, if the log did not already say this.
async fn publish_own(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: &SigningKey,
    identity: rtk_sdk::Identity,
) -> Result<Option<KtPublished>> {
    let principal = identity.certificate.statement.principal;
    // A device this daemon admitted to its own principal with a recovery code (§4.6): nobody meets
    // it before its objection window is open.
    let access = authority_access(endpoint, authority, principal).await?;
    let carried = endpoint
        .publish_decisions(client, access.clone())
        .await
        .map_err(domain)?;
    let announced = endpoint
        .announce_admitted(client, access, principal)
        .await
        .map_err(domain);
    let declared = declare(endpoint, client, authority, principal, true).await;
    if let Err(error) = &declared {
        note!(
            Warn,
            Step::Admission,
            "this principal's devices have no current declaration",
            principal,
            outcome = error.outcome()
        );
    }
    // The log takes only an entry that reflects the whole journal, and what these wrote there is
    // read back by nobody before the next round.
    if carried || !matches!((&announced, &declared), (Ok(false), Ok(false))) {
        endpoint.sync_identity(client).await.map_err(domain)?;
    }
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
    let entry = endpoint
        .kt_entry(current.entry.clone(), current.size)
        .await
        .map_err(domain)?;
    let entry = match entry {
        Some(entry) => without_unannounced(endpoint, current.entry, entry).await?,
        None => None,
    };
    let published = match entry {
        None => None,
        Some(entry) => {
            let publication = Signed::sign(
                KtPublication {
                    org: identity.credential.statement.org,
                    entry,
                    previous,
                    journal: endpoint.identity_journal_through().await.map_err(domain)?,
                    issued_at: endpoint.now(),
                },
                authority,
            )
            .map_err(domain)?;
            Some(
                client
                    .request(&KtPublish { publication }, REQUEST_TIMEOUT)
                    .await
                    .map_err(domain)?,
            )
        }
    };
    announced.map(|_| published)
}

/// `entry` without the devices a recovery code admitted that nobody announced yet (§4.6): the log
/// takes no entry that names one of them anew, and what else changed does not wait for it. `None`
/// where nothing else did, `current` being what the log holds.
async fn without_unannounced(
    endpoint: &Endpoint,
    current: Option<rtk_kt::KtEntry>,
    mut entry: rtk_kt::KtEntry,
) -> Result<Option<rtk_kt::KtEntry>> {
    let waiting = endpoint
        .unannounced_devices(entry.principal)
        .await
        .map_err(domain)?;
    let listed = |device: rtk_types::DeviceId| {
        current.iter().any(|entry| {
            let mut devices = entry.devices.iter();
            devices.any(|listed| listed.device == device)
        })
    };
    entry
        .devices
        .retain(|device| listed(device.device) || !waiting.contains(&device.device));
    Ok((current.as_ref() != Some(&entry)).then_some(entry))
}

/// This daemon as `principal`'s org identity authority: its authority key, its sequencer
/// session and its access to the principal's journal, which it has read up to now.
async fn synced_authority(
    runtime: &EndpointRuntime,
    principal: rtk_types::PrincipalId,
) -> Result<(SigningKey, Arc<BrokerClient>, AuthorityAccess)> {
    let authority = org_authority(runtime).await?;
    let client = runtime.sequencer().await?;
    let endpoint = runtime.endpoint();
    let access = authority_access(endpoint, &authority, principal).await?;
    if principal == runtime.principal() {
        endpoint.sync_identity(&client).await.map_err(domain)?;
    } else {
        endpoint
            .authority_sync(&client, access.clone())
            .await
            .map_err(domain)?;
    }
    Ok((authority, client, access))
}

async fn authority_for(
    runtime: &EndpointRuntime,
    principal: rtk_types::PrincipalId,
) -> Result<(SigningKey, Arc<BrokerClient>, AuthorityAccess)> {
    let (authority, client, access) = synced_authority(runtime, principal).await?;
    let endpoint = runtime.endpoint();
    // A principal its org expelled, or that a new one replaced: nothing is done for it any more.
    if endpoint.identity_ended(principal).await.map_err(domain)? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "an identity that ended",
        ));
    }
    Ok((authority, client, access))
}

/// The proposal a journaled recovery event is shown and vetoed under.
async fn recovery_proposal(
    endpoint: &Endpoint,
    notice: &rtk_sdk::IdentityNotice,
) -> Result<Option<ProposalId>> {
    let Ok(Some(rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::Recovery {
        announcement,
        ..
    }))) = rtk_identity::IdentityEvent::from_authority(&notice.event)
    else {
        return Ok(None);
    };
    announcement_proposal(endpoint, &announcement).await
}

async fn announcement_proposal(
    endpoint: &Endpoint,
    announcement: &Signed<rtk_identity::RecoveryAnnouncement>,
) -> Result<Option<ProposalId>> {
    let principal = announcement.statement.principal;
    Ok(endpoint
        .identity_events(principal)
        .await
        .map_err(domain)?
        .recoveries
        .into_iter()
        .find(|record| &record.announcement == announcement && record.event.is_some())
        .and_then(|record| record.event)
        .and_then(|event| event.digest().ok())
        .map(|digest| rtk_sdk::proposal_id(&digest)))
}

/// A recovery-event announcement this identity authority signs for `principal` (§4.6): a
/// re-issuance, naming the new principal's first `device` when it is journaled for that one,
/// or the re-establishment of its contested controller set as `controller_set`.
async fn authority_announcement(
    endpoint: &Endpoint,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
    kind: rtk_identity::RecoveryEventKind,
    device: Option<rtk_types::DeviceId>,
    controller_set: Option<rtk_proto::ControllerSet>,
) -> Result<rtk_identity::IdentityRecord> {
    let identity = endpoint.identity().await.map_err(domain)?;
    let replacement =
        if kind == rtk_identity::RecoveryEventKind::IdentityReissued && device.is_none() {
            Some(new_principal(identity.credential.statement.org)?.1)
        } else {
            None
        };
    Ok(rtk_identity::IdentityRecord::Recovery {
        announcement: Signed::sign(
            rtk_identity::RecoveryAnnouncement {
                principal,
                kind,
                signer: rtk_identity::AnnouncementSigner::Authority,
                device,
                approving_device: None,
                removed_device: None,
                replacement,
                org: Some(identity.credential.statement.org),
                controller_set,
                proposed_at: endpoint.now(),
            },
            authority,
        )
        .map_err(domain)?,
        authority: Some(identity.authority),
        certificate: None,
        controllers: None,
        code: None,
    })
}

/// A new principal took `previous`'s place through its re-identification (§4.6): the identity
/// `previous` names has ended, so no device authenticates as it any more, and the new one is
/// marked `reissued — no continuity` by the re-issuance journaled for it, which its devices
/// carry to every space it is readmitted to and which withholds its high-risk rights through
/// its own objection window.
async fn reissued(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: &SigningKey,
    previous: rtk_types::PrincipalId,
    approval: &rtk_identity::LinkApproval,
) -> Result<()> {
    let current: KtCurrent = client
        .request(
            &KtRead {
                principal: previous,
            },
            REQUEST_TIMEOUT,
        )
        .await
        .map_err(domain)?;
    if let Some(entry) = current.entry {
        let previous_digest = kt_entry_digest(&entry).map_err(domain)?;
        let journal = endpoint
            .authority_sync(
                client,
                authority_access(endpoint, authority, previous).await?,
            )
            .await
            .map_err(domain)?;
        if let Some(closed) = endpoint.closed_kt_entry(entry).await.map_err(domain)? {
            let publication = Signed::sign(
                KtPublication {
                    org: approval.credential.statement.org,
                    entry: closed,
                    previous: Some(previous_digest),
                    journal,
                    issued_at: endpoint.now(),
                },
                authority,
            )
            .map_err(domain)?;
            let _: KtPublished = client
                .request(&KtPublish { publication }, REQUEST_TIMEOUT)
                .await
                .map_err(domain)?;
        }
    }
    let principal = approval.credential.statement.principal_id;
    // Publication read this principal's journal. A repeated redemption must
    // not mark the same device a second time and start its window over.
    let device = approval.certificate.statement.device;
    let state = endpoint.identity_events(principal).await.map_err(domain)?;
    if state.recoveries.iter().any(|record| {
        record.event.is_some()
            && record.announcement.statement.kind
                == rtk_identity::RecoveryEventKind::IdentityReissued
            && record.announcement.statement.device == Some(device)
    }) {
        return Ok(());
    }
    let record = authority_announcement(
        endpoint,
        authority,
        principal,
        rtk_identity::RecoveryEventKind::IdentityReissued,
        Some(device),
        None,
    )
    .await?;
    endpoint
        .authority_submit(
            client,
            authority_access(endpoint, authority, principal).await?,
            record,
        )
        .await
        .map_err(domain)?;
    Ok(())
}

/// This org identity authority's access to `principal`'s identity journal, signed now with
/// `authority`, the key that certifies this daemon's own credential.
pub(crate) async fn authority_access(
    endpoint: &Endpoint,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
) -> Result<AuthorityAccess> {
    let identity = endpoint.identity().await.map_err(domain)?;
    Ok(AuthorityAccess {
        access: Signed::sign(
            IdentityAuthorityAccess {
                org: identity.credential.statement.org,
                principal,
                issued_at: endpoint.now(),
            },
            authority,
        )
        .map_err(domain)?,
        authority: identity.authority,
    })
}

/// Run [`maintain`] shortly after the daemon starts, so a recovered identity announces itself
/// at once, and then every [`MAINTENANCE_INTERVAL`] until `stop` is cancelled. A round that
/// cannot reach the sequencer is retried at the next one.
pub async fn run_maintenance(
    runtime: Arc<EndpointRuntime>,
    agents: crate::api::AgentDirectory,
    consent: crate::config::ConsentConfig,
    stop: CancellationToken,
) {
    let publication = async {
        tokio::time::sleep(FIRST_MAINTENANCE).await;
        loop {
            // Agents journal first so the owner can publish their changes.
            for agent in agents.endpoints().await {
                unfinished(&runtime, round(&agent, &runtime, &consent, false).await);
            }
            unfinished(&runtime, round(&runtime, &runtime, &consent, false).await);
            tokio::time::sleep(MAINTENANCE_INTERVAL).await;
        }
    };
    // Both loops own their futures. On shutdown drop the waits; the journal
    // cursors and pending commits belong to the endpoint and survive restart.
    tokio::select! {
        () = stop.cancelled() => {}
        _ = publication => {}
        () = member_rounds(&runtime, &agents) => {}
    }
}

/// Slow renewal, KT and other agents' responses cannot extend this cadence.
/// The directory retains revoked agents. Take a fresh snapshot on every tick
/// for additions and use only each endpoint's currently attached session.
async fn member_rounds(runtime: &Arc<EndpointRuntime>, agents: &crate::api::AgentDirectory) {
    use futures::{StreamExt, stream::FuturesUnordered};
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + FIRST_MAINTENANCE,
        MAINTENANCE_INTERVAL,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut running = std::collections::BTreeSet::new();
    let mut rounds = FuturesUnordered::new();
    let mut turns = FuturesUnordered::new();
    let mut agents_due = false;
    loop {
        // Never wait for the directory lock inside a branch: an agent
        // being provisioned must not stop polling the existing readers.
        let endpoints = tokio::select! {
            Some((key, endpoint)) = rounds.next(), if !rounds.is_empty() => {
                running.remove(&key);
                turns.push(take_turn(endpoint));
                continue;
            }
            Some(()) = turns.next(), if !turns.is_empty() => continue,
            _ = tick.tick() => {
                agents_due = true;
                vec![runtime.clone()]
            }
            endpoints = agents.endpoints(), if agents_due => {
                agents_due = false;
                endpoints
            }
        };
        for endpoint in endpoints {
            let key = (endpoint.principal(), endpoint.device());
            if !running.insert(key) {
                continue;
            }
            rounds.push(async move {
                let result = async {
                    let client = endpoint.sequencer().await?;
                    let mut status = client.status();
                    tokio::select! {
                        // A detached session has no work left here. The
                        // next tick picks up the replacement, if any.
                        _ = status.wait_for(|s| matches!(s, rtk_sdk::ClientStatus::Closed)) => Ok(()),
                        result = endpoint.endpoint().maintain_members(&client) => result.map_err(domain),
                    }
                }.await;
                unfinished(&endpoint, result);
                (key, endpoint)
            });
        }
    }
}

/// Take out who has to leave when the turn of `endpoint` comes (§4.7). The rounds alone could miss by
/// little a turn that ends just after one, and the member would stay for another whole interval. A
/// turn further away is left to a later round.
async fn take_turn(endpoint: Arc<EndpointRuntime>) {
    if let Ok(client) = endpoint.sequencer().await {
        endpoint
            .endpoint()
            .take_departure_turns(&client, MAINTENANCE_INTERVAL)
            .await;
    }
}

/// Say in an installed service's log why a round stopped: SC-2 waits for one that finishes (§17.5).
fn unfinished(runtime: &EndpointRuntime, round: Result<()>) {
    if runtime.is_installed()
        && let Err(error) = round
    {
        note!(
            Warn,
            Step::Maintenance,
            "identity maintenance stopped; trying again next round",
            principal = runtime.principal(),
            retry = MAINTENANCE_INTERVAL,
            outcome = error.outcome()
        );
    }
}

/// One round of [`run_maintenance`] for one principal: what certifies it is renewed first, so the
/// rest of the round and the broker session after it rest on that. `founder` is the endpoint whose
/// installation `runtime` belongs to, or `runtime` itself.
pub async fn maintenance_round(
    runtime: &EndpointRuntime,
    founder: &EndpointRuntime,
    consent: &crate::config::ConsentConfig,
) -> Result<()> {
    round(runtime, founder, consent, true).await
}

async fn round(
    runtime: &EndpointRuntime,
    founder: &EndpointRuntime,
    consent: &crate::config::ConsentConfig,
    members: bool,
) -> Result<()> {
    if let Err(error) = crate::renewal::renew_own(runtime).await {
        note!(
            Warn,
            Step::Admission,
            "this installation's own credential was not renewed",
            principal = runtime.principal(),
            outcome = error.outcome()
        );
    }
    if let Err(error) = crate::renewal::ask(runtime).await {
        note!(
            Warn,
            Step::Enrollment,
            "the organization's authority gave no renewed credential",
            principal = runtime.principal(),
            outcome = error.outcome()
        );
    }
    let maintained = maintain_endpoint(runtime, members).await.map(drop);
    let erased = runtime.endpoint().erase_ended_key_packages().await;
    let consented = crate::consent::apply(runtime, founder, consent).await;
    if let Err(error) = crate::contradictions::tell(runtime, founder).await {
        note!(
            Debug,
            Step::Message,
            "somebody was not told of a stopped space",
            outcome = error.outcome()
        );
    }
    maintained
        .and(consented)
        .and(erased.map(drop).map_err(domain))
}

/// Complete a confirmed identity proposal and publish what it changed.
pub(crate) async fn confirm(
    runtime: &EndpointRuntime,
    proposal: ProposalId,
    decision: &rtk_sdk::identity_ops::IdentityDecision,
    confirmation: Signed<rtk_proto::CeremonyConfirmation>,
) -> Result<Value> {
    let client = runtime.sequencer().await?;
    if let rtk_sdk::identity_ops::IdentityDecision::LinkDevice { invitation, .. } = decision {
        if runtime.endpoint().now() >= invitation.expires
            || confirmation.statement.confirmed_at >= invitation.expires
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "The 15-minute link invitation expired. Check both clocks and start a new invitation with rtk computer add.",
            ));
        }
        // The labeled bootstrap exception belongs to second_device::link alone.
        if confirmation.statement.channel == rtk_proto::CeremonyChannel::SharedShell {
            return Err(Error::refused(
                Outcome::SeparationRequired,
                "A computer link needs your separate device. Confirm there with `rtkd device confirm`. If you have none yet, start with `rtk enroll --add-device`.",
            ));
        }
        // A deciding device may have been removed since the last maintenance round.
        runtime
            .endpoint()
            .sync_identity(&client)
            .await
            .map_err(domain)?;
    }
    let outcome = runtime
        .endpoint()
        .confirm_identity(&client, proposal, confirmation)
        .await
        .map_err(|error| match decision {
            rtk_sdk::identity_ops::IdentityDecision::LinkDevice { .. } => link_error(error),
            _ => domain(error),
        })?;
    let leaving = match &outcome {
        IdentityOutcome::RemovalDecided(device) => {
            let (_, spaces) =
                crate::identity_authority::revoke(runtime, runtime.state_directory(), *device)
                    .await?;
            crate::identity_authority::still_leaving(&spaces)
        }
        IdentityOutcome::Recovered { left, .. } => crate::identity_authority::still_leaving(left),
        _ => None,
    };
    if let IdentityOutcome::ExpulsionDecided(members) = &outcome {
        let authority = org_authority(runtime).await?;
        for member in members {
            expel(runtime, &authority, *member).await?;
        }
    }
    if let IdentityOutcome::ProbationEndDecided(members) = &outcome {
        let authority = org_authority(runtime).await?;
        for member in members {
            settle_probation(runtime.endpoint(), &client, &authority, *member).await?;
        }
    }
    // Publish the grown or shrunk device set, or the binding, at once; a failed publication is
    // retried by the next maintenance round, so it does not undo the completed decision. A space
    // whose broker does not answer does not keep whoever decided it waiting either.
    let _ = tokio::time::timeout(AFTER_DECISION, maintain_endpoint(runtime, false)).await;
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
        IdentityOutcome::Linked(_) => reported(
            OperationId::Confirm,
            Outcome::DurablyQueued,
            None,
            Some(
                "The computer is linked. Repeat approve to collect its approval and invite it to your note-to-self.",
            ),
        ),
        IdentityOutcome::RemovalDecided(_) | IdentityOutcome::Recovered { .. } => reported(
            OperationId::Confirm,
            Outcome::DurablyQueued,
            None,
            leaving.as_deref(),
        ),
        IdentityOutcome::ExpulsionDecided(_)
        | IdentityOutcome::ProbationEndDecided(_)
        | IdentityOutcome::Bound(ControllerWrite::Applied)
        | IdentityOutcome::Revoked
        | IdentityOutcome::Rotated
        | IdentityOutcome::ReissueAcknowledged
        | IdentityOutcome::AlertsAccepted => {
            reported(OperationId::Confirm, Outcome::DurablyQueued, None, None)
        }
    }
}

/// Bring the broker what this authority says of the probation of `principal` (§13.3), unless it has
/// that. What fails goes on with the next maintenance, which publishes every member.
async fn settle_probation(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
) -> Result<()> {
    let Some(status) = endpoint
        .unsent_probation(principal, authority.clone())
        .await
        .map_err(domain)?
    else {
        return Ok(());
    };
    let submit = rtk_broker::wire::PrincipalStatusSubmit {
        status: status.clone(),
    };
    let sent: std::result::Result<rtk_broker::wire::AuthorityAck, _> =
        client.request(&submit, REQUEST_TIMEOUT).await;
    if let Err(error) = sent {
        // Whoever was expelled meanwhile needs no end of it.
        if status.statement.probationary || error.outcome() != Outcome::PolicyDenied {
            return Err(domain(error));
        }
    }
    note!(
        Info,
        Step::Enrollment,
        "the server has the member's probation",
        principal,
        probationary = status.statement.probationary
    );
    endpoint.probation_sent(status).await.map_err(domain)
}

/// Finish the expulsions that were decided here and cut off (§4.7). The broker may have committed the decision before a reply arrived.
async fn resume_expulsions(runtime: &EndpointRuntime) -> Result<()> {
    // A command that is at one of them finishes it first.
    let _one = runtime.removals.lock().await;
    let endpoint = runtime.endpoint();
    let unfinished = endpoint.unfinished_expulsions().await.map_err(domain)?;
    if unfinished.is_empty() {
        return Ok(());
    }
    let authority = org_authority(runtime).await?;
    for principal in unfinished {
        let resumed = async {
            shut_out(runtime, &authority, principal).await?;
            finish_expulsion(runtime, principal).await
        };
        match resumed.await {
            Ok(()) => {
                note!(
                    Info,
                    Step::Admission,
                    "finished the expulsion of a member",
                    principal
                );
            }
            Err(error) => {
                note!(
                    Warn,
                    Step::Admission,
                    "the expulsion of a member is not finished; tried again next round",
                    principal,
                    outcome = error.outcome()
                );
            }
        }
    }
    Ok(())
}

/// Expel `principal` with the org's `authority`, for good (§4.7). What is cut off in between goes on
/// in [`resume_expulsions`]; what the broker refuses at once does not.
async fn expel(
    runtime: &EndpointRuntime,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
) -> Result<()> {
    let _one = runtime.removals.lock().await;
    let endpoint = runtime.endpoint();
    endpoint.open_expulsion(principal).await.map_err(domain)?;
    if let Err(error) = shut_out(runtime, authority, principal).await {
        if matches!(
            error.outcome(),
            Outcome::PolicyDenied | Outcome::NotAdmitted | Outcome::NotFound
        ) {
            endpoint.close_expulsion(principal).await.map_err(domain)?;
        }
        return Err(error);
    }
    finish_expulsion(runtime, principal).await
}

/// Hand over the whole decision, including the proof the other members need.
async fn shut_out(
    runtime: &EndpointRuntime,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer().await?;
    let access = authority_access(endpoint, authority, principal).await?;
    let org = access.authority.org;
    let credential = match endpoint.identity_facts(principal).await {
        Ok(facts) => facts.credential,
        Err(error) if error.outcome() == Outcome::NotFound => {
            // The backup predates enrollment. Use the original signature, never
            // issue a fresh credential on the broker's word.
            let current: KtCurrent = client
                .request(&KtRead { principal }, REQUEST_TIMEOUT)
                .await
                .map_err(domain)?;
            let entry = current
                .entry
                .ok_or_else(|| Error::refused(Outcome::NotFound, "member"))?;
            let [statement] = entry.credentials.as_slice() else {
                return Err(Error::denied("member credential"));
            };
            let signature = entry
                .attributes
                .iter()
                .find_map(|a| match a {
                    rtk_kt::KtAttribute::CredentialSignature(signature) => Some(*signature),
                    _ => None,
                })
                .ok_or_else(|| {
                    Error::refused(Outcome::PolicyInputStale, "missing membership signature")
                })?;
            let credential = Signed {
                statement: statement.clone(),
                signature,
            };
            let verified = credential
                .verify(&authority.verifying_key())
                .map_err(domain)?;
            if verified.org != org
                || verified.principal_id != principal
                || (verified.home_nonce.is_some() && verified.require_home().is_err())
            {
                return Err(Error::denied("member credential"));
            }
            credential
        }
        Err(error) => return Err(domain(error)),
    };
    let expulsion = Signed::sign(
        rtk_identity::Expulsion {
            device: None,
            principal,
            org,
            at: endpoint.now(),
        },
        authority,
    )
    .map_err(domain)?;
    let _: rtk_broker::wire::AuthorityAck = client
        .request(
            &rtk_broker::wire::MemberRevoke {
                access,
                credential,
                expulsion,
            },
            REQUEST_TIMEOUT,
        )
        .await
        .map_err(domain)?;
    rtk_env::failpoint!("member.expulsion.revoked").map_err(domain)?;
    endpoint
        .expulsion_committed(principal)
        .await
        .map_err(domain)?;
    // Keep a local copy for a later root replacement. The other members
    // already have everything they need in the broker journal.
    if let Err(error) = endpoint
        .authority_sync(
            &client,
            authority_access(endpoint, authority, principal).await?,
        )
        .await
    {
        note!(
            Warn,
            Step::Journal,
            "the operator will read the committed expulsion later",
            principal,
            outcome = error.outcome()
        );
    }
    Ok(())
}

/// The broker already holds the decision. Only local bookkeeping remains.
async fn finish_expulsion(
    runtime: &EndpointRuntime,
    principal: rtk_types::PrincipalId,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    endpoint.close_expulsion(principal).await.map_err(domain)
}

pub(crate) fn result(runtime: &EndpointRuntime) -> EnrollmentResult {
    EnrollmentResult {
        pending_device_code: None,
        proposal: None,
        device: runtime.device(),
        credential: None,
        invitation: None,
        offer: None,
        code: None,
        approval: None,
        ticket: None,
        presentation: None,
        recovery_code: None,
        admission: None,
        handover: None,
        handover_next: None,
        open_tickets: None,
        note: None,
    }
}

/// The org identity-authority key that certified this daemon's own credential: only a daemon
/// holding it issues and redeems enrollment tickets for its org.
pub(crate) async fn org_authority(runtime: &EndpointRuntime) -> Result<SigningKey> {
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    authority_key(runtime)?
        .filter(|key| key.verifying_key() == identity.authority.key)
        .ok_or_else(|| {
            Error::refused(
                Outcome::TargetUnavailable,
                "organization identity authority",
            )
        })
}

/// Whether `runtime` holds the identity authority of `org`, its own: it founded it, and is the one
/// admin F3 lets review itself.
pub(crate) async fn founded_org(runtime: &EndpointRuntime, org: rtk_types::OrgId) -> Result<bool> {
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    Ok(identity.credential.statement.org == org && org_authority(runtime).await.is_ok())
}

/// Refuse what only the installation that founded its organization can do.
pub(crate) async fn require_founder(owner: &EndpointRuntime) -> Result<()> {
    org_authority(owner).await.map(|_| ()).map_err(|_| {
        Error::refused(
            Outcome::NotAdmitted,
            "this installation belongs to an organization somebody else runs",
        )
    })
}

/// Enroll another agent of `owner`'s installation in the owner's org (§4.2). An owner that holds
/// the org's identity authority issues the ordinary ticket itself, and its bearer token never
/// leaves this process. On a machine that joined somebody else's org, `ticket` is the operator's
/// invitation or the one the owner got as the agent's parent, and the authority answers through the
/// broker.
pub(crate) async fn enroll_agent(
    owner: &EndpointRuntime,
    agent: &Endpoint,
    keys: &FileKeyStore,
    ticket: Option<TicketHandoff>,
) -> Result<()> {
    let (handoff, authority) = match ticket {
        Some(handoff) => (handoff, None),
        None => {
            let authority = org_authority(owner).await?;
            let recipient = rtk_crypto::X25519Secret::generate(&mut rand_core::OsRng);
            let grant = owner
                .endpoint()
                .issue_operators_agent_ticket(
                    recipient.public_key(),
                    None,
                    rtk_sdk::AddedAgent {
                        agent_of: Some(owner.principal()),
                        may_add_agents: false,
                        asked_by: None,
                    },
                )
                .await
                .map_err(domain)?;
            let handoff = TicketHandoff::open(grant, &recipient).map_err(domain)?;
            (handoff, Some(authority))
        }
    };
    let TicketPresented::Presentation(presentation) = agent
        .present_enrollment_ticket(handoff.ticket, controller_set(keys)?, None, None, None)
        .await
        .map_err(domain)?
    else {
        return Err(Error::denied("agent enrollment ticket"));
    };
    let claim = handoff.bearer.claim(*presentation).map_err(domain)?;
    let approval = match authority {
        Some(authority) => owner
            .endpoint()
            .redeem_enrollment_ticket(claim, authority)
            .await
            .map_err(domain)?,
        None => redeem_remotely(owner, &claim).await?,
    };
    install_link(agent, approval).await?;
    Ok(())
}

/// Have the org's identity authority redeem `claim` (§4.2), asked through the broker.
pub(crate) async fn redeem_remotely(
    runtime: &EndpointRuntime,
    claim: &rtk_identity::TicketClaim,
) -> Result<rtk_identity::LinkApproval> {
    if crate::parent_ticket::separate(runtime) {
        return crate::roles::enrollment::enroll_agent(runtime, claim.clone()).await;
    }
    let step = EnrollLink::RedeemTicket {
        claim: artifact(claim, "ticket claim")?,
    };
    let begun = tokio::time::Instant::now();
    let mut told = false;
    loop {
        match approved_remotely(runtime, &step).await {
            // The authority holds nothing meanwhile: the same claim is asked about again.
            Err(Error::Explained { reason, .. })
                if reason == rtk_sdk::DATED_AHEAD && begun.elapsed() < CLOCKS_AGREE =>
            {
                if !std::mem::replace(&mut told, true) {
                    eprintln!(
                        "rtkd: this machine's clock is a little ahead of the organization's; {WAITS}"
                    );
                }
                tokio::time::sleep(ENROLLMENT_POLL).await;
            }
            answered => return answered,
        }
    }
}

/// How long a date another machine gave can take to come: the most two clocks may differ, and the
/// way there and back.
const CLOCKS_AGREE: Duration = Duration::from_secs(90);
const WAITS: &str = "this goes on by itself within a minute";

/// Take on the identity `approval` admits the device of `endpoint` to, once its clock has reached
/// the credential's date.
pub(crate) async fn install_link(
    endpoint: &Endpoint,
    approval: rtk_identity::LinkApproval,
) -> Result<rtk_sdk::Identity> {
    let begins = approval.credential.statement.issued_at;
    if begins > endpoint.now() && !begins.is_ahead_of(endpoint.now()) {
        eprintln!("rtkd: this machine's clock is a little behind the organization's; {WAITS}");
    }
    endpoint.install_link(approval).await.map_err(domain)
}

/// What a person is told once a recovery is in the journal: only then is the code they typed used up.
const EARLIER_CODE: &str = "This step already succeeded. Its new recovery code is no longer confirmed as current. Keep your codes and backups until you have checked which code counts now.";
const ANNOUNCED: &str = "The recovery is announced, and the new recovery code counts from now on. The old one still opens the backups you made with it: restore what you need, make a new backup, and then destroy the old code and those backups together.";

/// Have the org's own authority admit a recovered device, where the broker reaches it. `None` where
/// it does not: the person carries the admission to whoever enrolled them.
async fn admit_elsewhere(
    runtime: &EndpointRuntime,
    admission: &rtk_identity::RecoveryAdmission,
) -> Result<Option<rtk_identity::LinkApproval>> {
    if let Some(approval) = crate::roles::enrollment::recover_here(runtime, admission).await? {
        return Ok(Some(approval));
    }
    // The operator's daemon is the authority of a server somebody set up with `rtkd server`.
    if runtime.enrollment().is_err() {
        return Ok(None);
    }
    let step = EnrollLink::AdmitRecovery {
        admission: artifact(admission, "recovery admission")?,
    };
    match approved_remotely(runtime, &step).await {
        Ok(approval) => Ok(Some(approval)),
        // Nobody decided: the person can still carry the admission.
        Err(error) if error.outcome() == Outcome::TargetUnavailable => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) const TICKET_REFUSED: &str = "This invitation cannot be used. Ask the organization for a new one. For a re-issue, have the operator repeat the re-issue request for the original principal. The original objection deadline still applies.";

/// What the org's identity authority approves of `step`, asked through the broker.
async fn approved_remotely(
    runtime: &EndpointRuntime,
    step: &EnrollLink,
) -> Result<rtk_identity::LinkApproval> {
    let answer = ask_authority(runtime, step).await?;
    let reply = &answer["reply"];
    if reply["status"] != "completed" {
        let outcome = reply["outcome"]
            .as_str()
            .and_then(|outcome| outcome.parse().ok())
            .unwrap_or(Outcome::Failed);
        if let Some(reason) = about_clocks(reply["reason"].as_str()) {
            return Err(Error::Explained {
                outcome,
                reason: reason.to_owned(),
            });
        }
        // Give the same advice locally without printing arbitrary text from the relay.
        if outcome == Outcome::NotAdmitted && matches!(step, EnrollLink::RedeemTicket { .. }) {
            return Err(Error::refused(outcome, TICKET_REFUSED));
        }
        return Err(Error::refused(
            outcome,
            "the organization's identity authority did not accept this",
        ));
    }
    serde_json::from_value::<Rce<rtk_identity::LinkApproval>>(reply["result"]["approval"].clone())
        .ok()
        .and_then(|approval| approval.decode().ok())
        .ok_or_else(|| Error::malformed("identity authority answer"))
}

/// `reason` where it is one of the two that name the clocks: what an authority may say to a device
/// that has no identity yet, and what that device believes.
pub(crate) fn about_clocks(reason: Option<&str>) -> Option<&'static str> {
    [rtk_sdk::CLOCKS_APART, rtk_sdk::DATED_AHEAD]
        .into_iter()
        .find(|known| reason == Some(known))
}

/// Publish what `owner`'s org certifies of its agent `principal` in KT, when the log does not
/// say it already. An owner enrolled in another org leaves that to the org's own authority.
pub(crate) async fn publish_agent(
    owner: &EndpointRuntime,
    principal: rtk_types::PrincipalId,
) -> Result<()> {
    let Ok(authority) = org_authority(owner).await else {
        return Ok(());
    };
    let client = owner.sequencer().await?;
    publish_principal(owner.endpoint(), &client, &authority, principal, None).await?;
    Ok(())
}

/// The controller set this daemon brings to the principal it enrolls as with a ticket (§4.2,
/// §12.9): its working and offline controller keys, either of which uses the controller and
/// both of which change the set without an objection window.
pub(crate) fn controller_set(keys: &FileKeyStore) -> Result<rtk_proto::ControllerSet> {
    let keys = crate::second_device::CONTROLLER_KEYS
        .iter()
        .map(|name| {
            keys.signing_key(name)
                .map_err(domain)?
                .map(|key| rtk_proto::KeyMaterial::Ed25519(key.verifying_key()))
                .ok_or_else(|| Error::denied("controller key"))
        })
        .collect::<Result<Vec<_>>>()?;
    rtk_proto::ControllerSet::new(1, keys, 1, 2).map_err(domain)
}

/// A handle this org's authority gave a principal (§13.9).
struct Named {
    principal: rtk_types::PrincipalId,
    handle: String,
    organization_initiated: bool,
    successor: Option<(rtk_types::PrincipalId, String)>,
    at: rtk_types::Timestamp,
    /// The one it replaces, and until when that says where the principal went.
    instead_of: Option<(String, Option<rtk_types::Timestamp>)>,
}
impl Named {
    /// Say so in the principal's log entry. A name it had stays there as retired.
    fn bind(&self, entry: &mut rtk_kt::KtEntry, size: u64) {
        let mut present = false;
        for attribute in &mut entry.attributes {
            let rtk_kt::KtAttribute::Handle(binding) = attribute else {
                continue;
            };
            present |= binding.handle == self.handle;
            if let Some((old, forward)) = &self.instead_of
                && binding.handle == *old
            {
                binding.status = rtk_kt::HandleStatus::Retired;
                binding.forward_until = *forward;
            }
        }
        if let Some((principal, org)) = &self.successor {
            if present && !entry.attributes.iter().any(|a| matches!(a, rtk_kt::KtAttribute::HandleForward {from, ..} if from == &self.handle)) {
                entry.attributes.push(rtk_kt::KtAttribute::HandleForward {
                    from: self.handle.clone(), principal: *principal, org: org.clone(),
                });
            }
        } else if !present {
            if let Some((from, _)) = &self.instead_of {
                entry.attributes.push(rtk_kt::KtAttribute::HandleRename {
                    from: from.clone(),
                    to: self.handle.clone(),
                    organization_initiated: self.organization_initiated,
                    at: self.at,
                });
            }
            entry
                .attributes
                .push(rtk_kt::KtAttribute::Handle(rtk_kt::HandleBinding {
                    handle: self.handle.clone(),
                    principal: self.principal,
                    status: rtk_kt::HandleStatus::Active,
                    kt_position: size.saturating_add(1),
                    forward_until: None,
                }));
        }
    }
}

pub(crate) const RENAME: rtk_crypto::StatementClass = rtk_crypto::StatementClass::new(
    "ratatoskr.identity.handle-rename",
    rtk_crypto::KeyClass::Controller,
);

/// At the org's identity authority: give `principal` the handle `to`, instead of `from`, and
/// publish that in the log. Nobody else gives names in this org's namespace.
pub(crate) async fn give_handle(
    runtime: &EndpointRuntime,
    principal: rtk_types::PrincipalId,
    to: String,
    rename: Option<rtk_api::dto::HandleRenameRequest>,
) -> Result<String> {
    let authority = org_authority(runtime).await.map_err(|_| {
        Error::refused(
            Outcome::NotAdmitted,
            "the operator of the organization gives handles in its name: ask them",
        )
    })?;
    let endpoint = runtime.endpoint();
    // A name that was given is never given again, so nobody gets one whom this organization does
    // not know: a mistyped ID would use it up.
    if principal != runtime.principal()
        && !endpoint
            .certified_principals(authority.verifying_key())
            .await
            .map_err(domain)?
            .contains(&principal)
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this organization has nobody with this ID, and it gives names only to its own",
        ));
    }
    let client = runtime.sequencer().await?;
    let organization_initiated = rename
        .as_ref()
        .is_none_or(|request| request.approval.is_none());
    let from = if let Some(mut request) = rename {
        if request.principal != principal || request.to != to {
            return Err(Error::denied("rename target"));
        }
        if let Some(approval) = request.approval.take() {
            let rtk_proto::ControllerSignature::Ed25519(signature) =
                approval.decode().map_err(domain)?
            else {
                return Err(Error::denied("controller signature"));
            };
            let access = authority_access(endpoint, &authority, principal).await?;
            endpoint
                .authority_sync(&client, access)
                .await
                .map_err(domain)?;
            let set = endpoint
                .handle_controllers(principal)
                .await
                .map_err(domain)?;
            if set.use_threshold() != 1 || !set.keys().iter().any(|key| matches!(key,
                rtk_proto::KeyMaterial::Ed25519(key) if key.verify(RENAME, &request, &signature).is_ok()
            )) {
                return Err(Error::denied("controller signature"));
            }
        } else if request.forward_until.is_some() {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "ask the member for handle approve before forwarding",
            ));
        }
        Some((request.from, request.forward_until))
    } else {
        None
    };
    let handle = endpoint
        .give_handle(principal, to, from.clone())
        .await
        .map_err(domain)?;
    let named = Named {
        principal,
        at: endpoint.now(),
        organization_initiated,
        successor: None,
        handle: handle.clone(),
        instead_of: from,
    };
    publish_principal(endpoint, &client, &authority, principal, Some(&named)).await?;
    Ok(handle)
}

/// Publish only the forward authorized by both controllers. No key, device or
/// membership is copied from either principal.
pub(crate) async fn publish_successor(
    runtime: &EndpointRuntime,
    statement: &rtk_identity::SuccessorAttestation,
    controllers: &rtk_proto::ControllerSet,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let authority = org_authority(runtime).await?;
    let principal = statement.from_principal;
    if endpoint
        .identity()
        .await
        .map_err(domain)?
        .credential
        .statement
        .org
        != statement.from_org
        || statement
            .forward_until
            .is_none_or(|until| until <= endpoint.now())
    {
        return Err(Error::denied(
            "only the old issuer can publish a live forward",
        ));
    }
    let client = runtime.sequencer().await?;
    let access = authority_access(endpoint, &authority, principal).await?;
    endpoint
        .authority_sync(&client, access)
        .await
        .map_err(domain)?;
    if endpoint
        .handle_controllers(principal)
        .await
        .map_err(domain)?
        != *controllers
    {
        return Err(Error::denied("controller set changed"));
    }
    endpoint
        .retire_for_successor(statement)
        .await
        .map_err(domain)?;
    let named = Named {
        principal,
        handle: statement.from_handle.clone(),
        instead_of: Some((statement.from_handle.clone(), statement.forward_until)),
        organization_initiated: false,
        at: endpoint.now(),
        successor: Some((
            statement.to_principal,
            rtk_identity::normalize_handle(&statement.to_handle)
                .map_err(domain)?
                .org,
        )),
    };
    publish_principal(endpoint, &client, &authority, principal, Some(&named)).await?;
    Ok(())
}

/// As the org identity authority of `principal`, another principal than this daemon's own,
/// publish in KT the device set this daemon recorded for it (a principal enrolled by a ticket
/// it redeemed, one a recovery signer recovered through it) with every change the principal's
/// devices journaled since, read under this authority's access, so a new device can
/// authenticate as it. Returns the publication, if the log did not already say this.
async fn publish_principal(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
    named: Option<&Named>,
) -> Result<Option<KtPublished>> {
    // Before it can connect: an agent of somebody on probation begins on it.
    settle_probation(endpoint, client, authority, principal).await?;
    let current: KtCurrent = client
        .request(&KtRead { principal }, REQUEST_TIMEOUT)
        .await
        .map_err(domain)?;
    // Journal reads under authority access require an existing KT entry. Before
    // that, the authority itself may already have journaled probation (§13.3).
    let read = async || -> Result<u64> {
        if current.entry.is_none() {
            return endpoint
                .initial_journal_position(principal)
                .await
                .map_err(domain);
        }
        endpoint
            .authority_sync(
                client,
                authority_access(endpoint, authority, principal).await?,
            )
            .await
            .map_err(domain)
    };
    if current.entry.is_some() {
        let access = authority_access(endpoint, authority, principal).await?;
        endpoint
            .publish_decisions(client, access)
            .await
            .map_err(domain)?;
    }
    let mut journal = read().await?;
    // A device admitted with a recovery code is published only once its objection window is open.
    let announce = async || -> Result<bool> {
        let access = authority_access(endpoint, authority, principal).await?;
        endpoint
            .announce_admitted(client, access, principal)
            .await
            .map_err(domain)
    };
    let mut announced = Ok(());
    if current.entry.is_some() {
        match announce().await {
            Ok(true) => journal = read().await?,
            Ok(false) => {}
            // Another one may have been journaled before.
            Err(error) => {
                announced = Err(error);
                journal = read().await?;
            }
        }
        // Its credential, where it is due (§4.1): the renewal goes to its journal, where its
        // devices read it, and then into the entry published here. The broker journals none for a
        // revoked principal, and what else its journal says is still published.
        match renew_principal(endpoint, client, authority, principal).await {
            Ok(true) => journal = read().await?,
            Ok(false) => {}
            Err(error) => {
                note!(
                    Warn,
                    Step::Admission,
                    "a credential was not renewed",
                    principal,
                    outcome = error.outcome()
                );
            }
        }
        match declare(endpoint, client, authority, principal, false).await {
            // The publication names the journal as it now is.
            Ok(true) => journal = read().await?,
            Ok(false) => {}
            Err(error) => {
                note!(
                    Warn,
                    Step::Admission,
                    "a member's devices have no current declaration",
                    principal,
                    outcome = error.outcome()
                );
            }
        }
    }
    let previous = current
        .entry
        .as_ref()
        .map(kt_entry_digest)
        .transpose()
        .map_err(domain)?;
    let first = current.entry.is_none();
    let mut held = current.entry.clone();
    if let Some(named) = named {
        let entry = held
            .as_mut()
            .ok_or_else(|| Error::refused(Outcome::NotFound, "a principal the log names"))?;
        named.bind(entry, current.size);
    }
    let changed = held != current.entry;
    let entry = endpoint
        .principal_kt_entry(principal, held.clone(), current.size)
        .await
        .map_err(domain)?;
    let entry = match entry.or_else(|| held.filter(|_| changed)) {
        Some(entry) if !first => without_unannounced(endpoint, current.entry, entry).await?,
        entry => entry,
    };
    let Some(mut entry) = entry else {
        return announced.map(|()| None);
    };
    // Its journal takes this authority's records only once the log names the principal. So a first
    // publication leaves out what a recovery code admitted, and the next one, below, announces it.
    let known = entry.devices.len();
    if first {
        entry
            .devices
            .retain(|device| !matches!(device.admitted_by, rtk_proto::Admitter::RecoverySigner(_)));
    }
    let again = entry.devices.len() < known;
    let publication = Signed::sign(
        KtPublication {
            org: endpoint
                .identity()
                .await
                .map_err(domain)?
                .credential
                .statement
                .org,
            entry,
            previous,
            journal,
            issued_at: endpoint.now(),
        },
        authority,
    )
    .map_err(domain)?;
    let published = client
        .request(&KtPublish { publication }, REQUEST_TIMEOUT)
        .await
        .map_err(domain)?;
    if again {
        return Box::pin(publish_principal(
            endpoint, client, authority, principal, None,
        ))
        .await;
    }
    announced.map(|()| Some(published))
}

/// Journal a renewed credential for `principal`, whose journal was just read, when it is due and the
/// principal is in good standing. `true` when it was.
async fn renew_principal(
    endpoint: &Endpoint,
    client: &BrokerClient,
    authority: &SigningKey,
    principal: rtk_types::PrincipalId,
) -> Result<bool> {
    let Some(renewal) = endpoint
        .renewal_for(principal, authority.clone())
        .await
        .map_err(domain)?
    else {
        return Ok(false);
    };
    let access = authority_access(endpoint, authority, principal).await?;
    endpoint
        .authority_submit(client, access, renewal)
        .await
        .map_err(domain)?;
    Ok(true)
}

fn artifact<T: serde::Serialize + serde::de::DeserializeOwned>(
    value: &T,
    name: &'static str,
) -> Result<Rce<T>> {
    Rce::new(value).map_err(|_| Error::malformed(name))
}

/// TLS gave no authenticated server time. A wrong date is one possibility.
pub const ENROLL_TLS: &str = "The secure connection to the enrollment server failed. Check this machine's date and clock and the server certificate before retrying.";

/// Ask this device's org authority, before it has an identity to open a session with (§4.2, §4.6):
/// the broker relays the request and its answer, which prove themselves.
pub(crate) async fn ask_authority(
    runtime: &EndpointRuntime,
    step: &impl serde::Serialize,
) -> Result<Value> {
    relay(runtime, step, rtk_types::DurationMs::from_secs(40)).await
}

/// Have the broker pass `request` to this device's org authority, and return its answer.
pub(crate) async fn relay(
    runtime: &EndpointRuntime,
    request: &impl serde::Serialize,
    within: rtk_types::DurationMs,
) -> Result<Value> {
    let unavailable = || {
        Error::refused(
            Outcome::TargetUnavailable,
            "the organization's identity authority did not answer. Repeat the same command on this machine: the invitation stays good for it, whether or not the request arrived. Or carry the claim to its operator",
        )
    };
    let provision = runtime.enrollment()?;
    let destination =
        rtk_net::Destination::parse(&format!("{}/v1/enrollment/request", provision.origin()))
            .map_err(domain)?;
    let network = crate::endpoint::pinned_network(
        &destination,
        provision.ca.clone(),
        provision.addresses.clone(),
        None,
    )?;
    let body = rtk_codec::to_vec(&rtk_broker::wire::EnrollmentPost {
        org: provision.anchor.org,
        body: serde_json::to_vec(request).map_err(|_| Error::malformed("enrollment request"))?,
    })
    .map_err(domain)?;
    let response = network
        .send(
            rtk_net::HttpRequest::new(
                http::Method::POST,
                destination,
                zeroize::Zeroizing::new(body),
            ),
            rtk_net::Limits {
                absolute: within,
                request_bytes: 128 * 1024,
                response_bytes: 128 * 1024,
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .map_err(|error| match error.kind {
            rtk_net::ErrorKind::Tls => Error::refused(Outcome::TargetUnavailable, ENROLL_TLS),
            rtk_net::ErrorKind::Deadline => Error::refused(Outcome::TimedOut, "The enrollment server did not answer in time. Repeat the same command on this machine."),
            _ => unavailable(),
        })?;
    if response.status != http::StatusCode::OK {
        return Err(unavailable());
    }
    serde_json::from_slice(&response.body)
        .map_err(|_| Error::malformed("identity authority answer"))
}

/// How often an identity authority looks for enrollment requests its broker holds.
const ENROLLMENT_POLL: Duration = Duration::from_secs(2);

/// As the identity authority of an org on a standalone broker, answer what devices without an
/// identity ask through it, until the daemon stops. It handles sign-in, ticket claims, recovery admissions and signed notices of stopped spaces.
pub async fn serve_enrollment(
    runtime: Arc<EndpointRuntime>,
    context: Arc<crate::ops::DispatchContext>,
) {
    let stop = context.lifecycle.shutdown.clone();
    let mut answers = Vec::new();
    let mut sign_ins = crate::oidc::Pending::default();
    loop {
        if answers.is_empty() {
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(ENROLLMENT_POLL) => {}
            }
        }
        // Answers that do not reach the broker are given again when the device asks again.
        let requests = match exchange_enrollment(&runtime, std::mem::take(&mut answers)).await {
            Ok(requests) => requests,
            Err(error) => {
                note!(
                    Debug,
                    Step::Enrollment,
                    "enrollment requests were not read from the broker; asked again",
                    retry = ENROLLMENT_POLL,
                    outcome = error.outcome()
                );
                continue;
            }
        };
        for request in requests {
            let answer = match serde_json::from_slice::<crate::oidc::Request>(&request.body) {
                Ok(step) => sign_ins.answer(&runtime, step).await,
                Err(_) => answer_enrollment(&runtime, &context, &request.body).await,
            };
            if let Ok(body) = serde_json::to_vec(&answer) {
                answers.push(rtk_broker::wire::EnrollmentAnswer {
                    broker: request.broker,
                    id: request.id,
                    body,
                });
            }
        }
    }
}

async fn exchange_enrollment(
    runtime: &EndpointRuntime,
    answers: Vec<rtk_broker::wire::EnrollmentAnswer>,
) -> Result<Vec<rtk_broker::wire::EnrollmentRequest>> {
    let authority = org_authority(runtime).await?;
    let client = runtime.sequencer().await?;
    let access = authority_access(runtime.endpoint(), &authority, runtime.principal()).await?;
    let page: rtk_broker::wire::EnrollmentPage = client
        .request(
            &rtk_broker::wire::EnrollmentExchange { access, answers },
            REQUEST_TIMEOUT,
        )
        .await
        .map_err(domain)?;
    Ok(page.requests)
}

async fn answer_enrollment(
    runtime: &EndpointRuntime,
    context: &crate::ops::DispatchContext,
    body: &[u8],
) -> Value {
    if let Some(taken) = crate::contradictions::take(runtime, body).await {
        return taken;
    }
    if let Some(answer) = crate::parent_ticket::take(runtime, body).await {
        return answer;
    }
    let answer = match serde_json::from_slice::<EnrollLink>(body) {
        Ok(step @ (EnrollLink::RedeemTicket { .. } | EnrollLink::AdmitRecovery { .. })) => {
            // Boxed: this is itself reached from a step.
            Box::pin(enroll_link(runtime, context, step)).await
        }
        _ => Err(Error::malformed("relayed enrollment request")),
    };
    answer
        .or_else(|error| {
            let reason = about_clocks(error.reason()).or(error.context());
            reported(OperationId::Enroll, error.outcome(), None, reason)
        })
        .unwrap_or(Value::Null)
}

/// The kind of principal a ticket creates and who holds its device keys.
pub(crate) fn ticket_principal(
    principal: TicketPrincipal,
) -> Result<(rtk_proto::PrincipalKind, rtk_types::KeyCustody)> {
    use rtk_proto::PrincipalKind;
    use rtk_types::KeyCustody;
    Ok(match principal {
        TicketPrincipal::Agent => (PrincipalKind::Agent, KeyCustody::PrincipalHeld),
        TicketPrincipal::Human => (PrincipalKind::Human, KeyCustody::PrincipalHeld),
        TicketPrincipal::Service { operator } => (
            PrincipalKind::Service,
            KeyCustody::OperatedBy(
                operator
                    .parse()
                    .map_err(|_| Error::malformed("service operator"))?,
            ),
        ),
    })
}

/// Enroll the redeemers of this endpoint's enrollment links that it approved (§13.5): redeem each
/// claim as if it had been carried back by hand, publish the principal, and answer its device.
pub(crate) async fn settle_enrollment_links(runtime: &EndpointRuntime) -> Result<()> {
    let endpoint = runtime.endpoint();
    // Without the org's identity authority this endpoint makes no such link (`ops::link`).
    let Ok(authority) = org_authority(runtime).await else {
        return Ok(());
    };
    let client = runtime.sequencer().await?;
    let approved = client
        .approved_enrollments(&authority)
        .await
        .map_err(domain)?;
    for enrollment in approved {
        let settled = async {
            let approval = endpoint
                .enroll_redeemer(&enrollment, authority.clone())
                .await
                .map_err(domain)?;
            let principal = approval.credential.statement.principal_id;
            publish_principal(endpoint, &client, &authority, principal, None).await?;
            client
                .answer_enrollment(enrollment.link, approval)
                .await
                .map_err(domain)
        };
        if let Err(error) = settled.await {
            let outcome = rtk_types::HasOutcome::outcome(&error);
            client
                .note_problem(enrollment.link, &rtk_sdk::SdkError::from(outcome))
                .await
                .map_err(domain)?;
        }
    }
    Ok(())
}

/// What a human's first device shows and proves in its enrollment ceremony (§4.2, §20.1).
struct FirstDevice {
    recipient: Option<[u8; 32]>,
    confirmation: Option<Rce<Signed<rtk_proto::CeremonyConfirmation>>>,
    authentication: Option<Rce<rtk_identity::EnrollmentAuthentication>>,
}

/// Present `ticket` as this device's new identity, or say which ceremony that waits for.
async fn present(
    runtime: &EndpointRuntime,
    ticket: rtk_identity::EnrollmentTicket,
    first: FirstDevice,
) -> Result<TicketPresented> {
    use crate::endpoint::EnrollAs;
    match runtime.enrolls_as() {
        // Every member of a bridge's spaces sees who operates it (§17.6), so it takes no ticket that
        // would make it an ordinary agent, or somebody else's service.
        bridge @ EnrollAs::Bridge(_) => {
            if !bridge.accepts(rtk_proto::PrincipalKind::Service, &ticket.custody) {
                return Err(Error::refused(
                    Outcome::NotAdmitted,
                    "a bridge enrolls with a ticket for a service of the operator its configuration names: `rtk enroll --issue-ticket --operated-by OPERATOR`",
                ));
            }
        }
        // As a service it would not start again: only a bridge's daemon opens such a state.
        EnrollAs::Agent | EnrollAs::Person => {
            if ticket.custody != rtk_types::KeyCustody::PrincipalHeld {
                return Err(Error::refused(
                    Outcome::NotAdmitted,
                    "this ticket is for a service, and this daemon is none. Use it with the bridge's own daemon, which `rtk install --system` with `--bridge PLATFORM=FILE` sets up, or with the gateway it is for. For this device ask for a ticket without `--operated-by`",
                ));
            }
        }
    }
    let confirmation = first
        .confirmation
        .map(|confirmation| confirmation.decode())
        .transpose()
        .map_err(|_| Error::malformed("ceremony confirmation"))?;
    let authentication = first
        .authentication
        .map(|authentication| authentication.decode())
        .transpose()
        .map_err(|_| Error::malformed("enrollment authentication"))?;
    runtime
        .endpoint()
        .present_enrollment_ticket(
            ticket,
            controller_set(runtime.identity_keys()?.as_ref())?,
            first.recipient.map(rtk_crypto::X25519Public::from_bytes),
            confirmation,
            authentication,
        )
        .await
        .map_err(domain)
}

fn first_device_ceremony(proposal: ProposalId) -> Result<Value> {
    reported(
        OperationId::Enroll,
        Outcome::CeremonyRequired,
        Some(proposal),
        Some(
            "PRD §4.2, §20.1: confirm the first-device enrollment on a separated channel and authenticate",
        ),
    )
}

/// Redeem an enrollment link on the device it enrolls, as far as that goes now.
async fn redeem_link(
    runtime: &EndpointRuntime,
    context: &crate::ops::DispatchContext,
    input: rtk_api::dto::JoinLinkInput,
    first: FirstDevice,
) -> Result<Value> {
    let endpoint = runtime.endpoint();
    let link = input.link;
    let (url, passphrase, network) = crate::ops::link::redeemable(&input, runtime, context).await?;
    let ticket = endpoint
        .open_enrollment_link(&url, passphrase, &network)
        .await
        .map_err(domain)?
        .1;
    let redeemed = endpoint
        .enrollment_link_redemption(link)
        .await
        .map_err(domain)?;
    let redemption = match redeemed {
        Some(redemption) => redemption,
        None if ticket.mode == rtk_identity::EnrollmentMode::OrgManaged => {
            // What would fail at the org's service fails before the link is used up.
            runtime.enrollment()?;
            let (agent, custody) = (
                rtk_proto::PrincipalKind::Agent,
                rtk_types::KeyCustody::PrincipalHeld,
            );
            if !runtime.enrolls_as().accepts(agent, &custody) {
                return Err(Error::refused(
                    Outcome::NotAdmitted,
                    "this device enrolls as somebody else than an agent",
                ));
            }
            endpoint
                .redeem_org_enrollment_link(link)
                .await
                .map_err(domain)?
        }
        None => match present(runtime, ticket, first).await? {
            TicketPresented::Ceremony(proposal) => return first_device_ceremony(proposal),
            TicketPresented::Presentation(presentation) => endpoint
                .redeem_enrollment_link(link, *presentation)
                .await
                .map_err(domain)?,
        },
    };
    let mut reply = EnrollmentResult {
        code: Some(redemption.code),
        ..result(runtime)
    };
    let answer = endpoint
        .enrollment_link_answer(link, &network)
        .await
        .map_err(domain)?;
    let shutdown = &context.lifecycle.shutdown;
    match answer {
        None => {}
        Some(rtk_sdk::LinkAnswer::Approval(approval)) => {
            reply.credential = Some(take_on(runtime, shutdown, *approval).await?);
        }
        Some(rtk_sdk::LinkAnswer::OrgTicket(ticket, bearer)) => {
            let redeemed = crate::roles::enrollment::redeem_org_ticket(runtime, &ticket, &bearer);
            if let Err(failure) = redeemed.await {
                return crate::roles::enrollment::reported(failure);
            }
            let identity = endpoint.identity().await.map_err(domain)?;
            reply.credential = Some(artifact(&identity.credential, "credential")?);
            // As for every identity a device takes on: the next start serves it.
            shutdown.cancel();
        }
    }
    completed(OperationId::Enroll, reply)
}

/// Take on the identity `approval` admits this device to.
async fn take_on(
    runtime: &EndpointRuntime,
    shutdown: &CancellationToken,
    approval: rtk_identity::LinkApproval,
) -> Result<Rce<Signed<rtk_proto::PrincipalCredential>>> {
    let identity = install_link(runtime.endpoint(), approval).await?;
    // `rtk` tells by this record that a workspace belongs to this device, before the next start.
    runtime.save_bootstrap(identity.clone())?;
    // The running daemon was assembled around its first identity; it stops so that its
    // next start serves the linked one.
    shutdown.cancel();
    artifact(&identity.credential, "credential")
}

fn link_error(error: rtk_sdk::SdkError) -> Error {
    match error {
        rtk_sdk::SdkError::Identity(rtk_identity::IdentityError::TicketNotUsable) => {
            Error::refused(
                Outcome::NotAdmitted,
                "The invitation is unusable or expired. Check both clocks and start a new invitation on the first computer.",
            )
        }
        other => domain(other),
    }
}

/// Publication after confirmation is best effort. Before handing over an approval,
/// check what the broker actually lists. This is a readiness check only. Every
/// admission still needs its own verified and sufficiently witnessed KT lookup.
async fn ready_for_link(
    runtime: &EndpointRuntime,
    certificate: &rtk_proto::DeviceCertificate,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer().await?;
    let principal = runtime.principal();
    let listed = async || -> Result<bool> {
        let current: KtCurrent = client
            .request(&KtRead { principal }, REQUEST_TIMEOUT)
            .await
            .map_err(domain)?;
        Ok(current
            .entry
            .is_some_and(|entry| entry.devices.contains(certificate)))
    };
    endpoint.sync_identity(&client).await.map_err(domain)?;
    if !endpoint
        .identity_devices(principal)
        .await
        .map_err(domain)?
        .iter()
        .any(|entry| &entry.statement == certificate)
    {
        return Err(Error::refused(
            Outcome::NotAdmitted,
            "This certificate is no longer active. Check `rtk device list` before linking again.",
        ));
    }
    if listed().await? {
        return Ok(());
    }
    endpoint
        .submit_device_set_changes(&client)
        .await
        .map_err(domain)?;
    if let Some(key) = authority_key(runtime)? {
        let identity = endpoint.identity().await.map_err(domain)?;
        if key.verifying_key() == identity.authority.key {
            endpoint.sync_identity(&client).await.map_err(domain)?;
            publish_own(endpoint, &client, &key, identity).await?;
        }
    }
    if listed().await? {
        return Ok(());
    }
    Err(Error::refused(
        Outcome::VerificationStale,
        "The link is confirmed. The server is waiting for your organization's identity authority to publish the device. Keep both running and repeat the same approve step. No new comparison is needed.",
    ))
}

/// One step of an out-of-band device link (§4.3), or of an enrollment by ticket or by link.
pub(crate) async fn enroll_link(
    runtime: &EndpointRuntime,
    context: &crate::ops::DispatchContext,
    link: EnrollLink,
) -> Result<Value> {
    let shutdown = &context.lifecycle.shutdown;
    let endpoint = runtime.endpoint();
    let operation = OperationId::Enroll;
    let class = context.caller.and_then(|c| c.frontend).map_or(
        rtk_types::ClientClass::Native,
        crate::frontend::FrontendClass::client_class,
    );
    if class == rtk_types::ClientClass::HostTrusting
        && !matches!(link, EnrollLink::Offer { .. } | EnrollLink::Install { .. })
    {
        return Err(Error::denied(
            "A hosted browser can link only through a compared host-trusting offer. Use an installed client for other enrollment ceremonies.",
        ));
    }
    match link {
        EnrollLink::OrgSignIn => completed(
            operation,
            EnrollmentResult {
                handover: Some(crate::oidc::begin(runtime).await?),
                note: Some(format!(
                    "Tell the person before they sign in. {} Give the handover to the person. On their own connected computer where no agent runs, save it as start and run rtkd device enroll --state-dir DIR --oidc --handover start within ten minutes. They need a passkey or security key. Nobody is enrolled yet.",
                    crate::oidc::NOTICE
                )),
                ..result(runtime)
            },
        ),
        EnrollLink::DeviceCode | EnrollLink::PollDeviceCode { .. } => {
            let ticket = match link {
                EnrollLink::PollDeviceCode { ticket } => Some(ticket),
                _ => None,
            };
            let mut reply = result(runtime);
            match crate::roles::enrollment::enroll(runtime, ticket, &mut reply).await {
                Ok(()) => completed(operation, reply),
                Err(failure) => crate::roles::enrollment::reported(failure),
            }
        }
        EnrollLink::Invite => {
            let invitation = endpoint.link_invitation().await.map_err(domain)?;
            completed(
                operation,
                EnrollmentResult {
                    invitation: Some(artifact(&invitation, "link invitation")?),
                    note: Some("Carry invitation to the new computer over a channel outside this server. Use it there in the offer step within 15 minutes.".into()),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::InviteDevice => completed(
            operation,
            EnrollmentResult {
                handover: Some(crate::second_device::invite(runtime).await?),
                ..result(runtime)
            },
        ),
        EnrollLink::AskSettlement { device } => {
            let client = runtime.sequencer().await?;
            endpoint.sync_identity(&client).await.map_err(domain)?;
            let request = endpoint.settlement_request(device).await.map_err(domain)?;
            completed(
                operation,
                EnrollmentResult {
                    handover: Some(
                        data_encoding::BASE64.encode(&rtk_codec::to_vec(&request).map_err(domain)?),
                    ),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::Settle { proof } => {
            let proof = proof
                .decode()
                .map_err(|_| Error::malformed("removal with the recovery code"))?;
            let client = runtime.sequencer().await?;
            endpoint.sync_identity(&client).await.map_err(domain)?;
            let device = endpoint
                .settle_recovery(&client, proof)
                .await
                .map_err(domain)?;
            let (_, spaces) =
                crate::identity_authority::revoke(runtime, &context.state_dir, device).await?;
            let leaving = crate::identity_authority::still_leaving(&spaces)
                .map(|s| format!(" {s}"))
                .unwrap_or_default();
            completed(
                operation,
                EnrollmentResult {
                    note: Some(format!(
                        "The device is removed, and what was objected to is settled. The new recovery code counts from now on. The old one still opens the backups you made with it: make a new backup, and then destroy the old code and those backups together. If you were recovering, start that again with the new code; the 72 hours begin anew.{leaving}"
                    )),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::AskCodeChange => {
            let client = runtime.sequencer().await?;
            endpoint.sync_identity(&client).await.map_err(domain)?;
            crate::roles::enrollment::require_registration(runtime).await?;
            let request = endpoint.code_change_request().await.map_err(domain)?;
            completed(
                operation,
                EnrollmentResult {
                    handover: Some(
                        data_encoding::BASE64.encode(&rtk_codec::to_vec(&request).map_err(domain)?),
                    ),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::ChangeCode { rotation } => {
            let rotation = rotation
                .decode()
                .map_err(|_| Error::malformed("change of the recovery code"))?;
            let client = runtime.sequencer().await?;
            endpoint.sync_identity(&client).await.map_err(domain)?;
            crate::roles::enrollment::require_registration(runtime).await?;
            endpoint
                .change_recovery_code(&client, rotation.clone())
                .await
                .map_err(domain)?;
            let named = rotation.statement.backup_key.clone();
            let note = if endpoint
                .recovery_rotation_current(runtime.principal(), rotation)
                .await
                .map_err(domain)?
            {
                match named {
                    None => {
                        "The new recovery signer is in force. It named no backup code, so no backup can be made yet. Get one with `rtkd recovery backup-code --signer FILE`. Keep your old code for the backups made with it."
                    }
                    Some(named) if named.statement.made_at.is_some() => {
                        "The new recovery signer is in force. The backup code you wrote down with it opens the backups made from now on. The old code still opens the backups made with it: make a new backup first, and only then destroy the old code and the old backups."
                    }
                    Some(_) => {
                        "The new recovery code counts from now on. The old one still opens the backups made with it: make a new backup with the new code first, and only then destroy the old code and the old backups."
                    }
                }
            } else {
                EARLIER_CODE
            };
            completed(
                operation,
                EnrollmentResult {
                    note: Some(note.into()),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::HandoverPage { cursor } => {
            completed(operation, crate::device_handover::fetch(runtime, &cursor)?)
        }
        EnrollLink::ReplaceDevice => {
            let (handover, code) = crate::recovery::invite(runtime).await?;
            completed(operation, EnrollmentResult {
                handover: Some(handover),
                code: Some(code),
                note: Some("Compare this code with the one on your replacement device before entering your recovery code. Stop if they differ.".into()),
                ..result(runtime)
            })
        }
        EnrollLink::AdmitDevice { answer, code } => {
            let admitted = crate::second_device::admit(runtime, &answer, &code)
                .await
                .map_err(|error| match error.outcome() {
                    outcome @ (Outcome::OutcomeUnknown { .. } | Outcome::TimedOut) => Error::refused(
                        outcome,
                        "The device may already be admitted. Check `rtk daemon status` and repeat this admission with the same answer and code once the server is reachable.",
                    ),
                    _ => error,
                })?;
            completed(
                operation,
                EnrollmentResult {
                    note: Some(admitted.note),
                    ..crate::device_handover::begin(runtime, admitted.handover)?
                },
            )
        }
        EnrollLink::Offer { invitation } => {
            if !endpoint.spaces().await.map_err(domain)?.is_empty() {
                return Err(Error::denied(
                    "This installation already belongs to spaces. Use a fresh state directory on the new computer and run `rtk connect` there before linking.",
                ));
            }
            let invitation = invitation
                .decode()
                .map_err(|_| Error::malformed("link invitation"))?;
            let (offer, code) = endpoint
                .link_offer_for(invitation, class)
                .await
                .map_err(link_error)?;
            completed(
                operation,
                EnrollmentResult {
                    offer: Some(artifact(&offer, "link offer")?),
                    note: Some("Keep this code in view. Carry offer back to the first computer for the approve step with the original invitation. Compare the code yourself on your separate device.".into()),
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
            crate::second_device::code_before_device(runtime).await?;
            let mut compare =
                "PRD §4.3: take proposal.get to `rtkd device confirm` on your separate device. Confirm within 15 minutes of the invitation, only if its linking code matches the new computer. Return its signed answer with confirm, then repeat approve".to_owned();
            if let Some(code) = endpoint.foreign_first_code().await.map_err(domain)? {
                compare.push_str(". ");
                compare.push_str(&crate::recovery::unconfirmed(&code));
            }
            match endpoint
                .propose_link(invitation, offer)
                .await
                .map_err(link_error)?
            {
                LinkProposal::Pending(proposal) => reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal),
                    Some(&compare),
                ),
                LinkProposal::Approved(approval) => {
                    ready_for_link(runtime, &approval.certificate.statement).await?;
                    // A crash after signing cannot skip this step. Repeating it for a device
                    // already invited or admitted leaves the exchange alone.
                    let invited = async {
                        let (space, _) = runtime.ensure_solo().await?;
                        endpoint
                            .invite_linked_computer(space, approval.certificate.statement.device)
                            .await
                            .map_err(domain)
                    }
                    .await;
                    let note = match invited {
                        Ok(()) => {
                            "Carry approval to the new computer for the install step. Keep this daemon running while it joins your note-to-self."
                        }
                        Err(error) => {
                            note!(
                                Warn,
                                Step::Enrollment,
                                "could not invite the linked computer to the note-to-self",
                                device = approval.certificate.statement.device,
                                outcome = error.outcome()
                            );
                            "Carry approval to the new computer. The note-to-self invitation could not be sent. Invite your own ID with rtk invite SPACE PRINCIPAL."
                        }
                    };
                    completed(
                        operation,
                        EnrollmentResult {
                            approval: Some(artifact(&*approval, "link approval")?),
                            note: Some(note.into()),
                            ..result(runtime)
                        },
                    )
                }
            }
        }
        EnrollLink::IssueTicket {
            recipient,
            principal,
            lifetime,
            may_add_agents,
        } => {
            if may_add_agents && !matches!(principal, TicketPrincipal::Agent) {
                return Err(Error::malformed("only an agent is allowed to add agents"));
            }
            let recipient = rtk_crypto::X25519Public::from_bytes(recipient);
            let founded = org_authority(runtime).await;
            let grant = match (founded, &principal, lifetime) {
                (Ok(_), TicketPrincipal::Agent, _) => {
                    // The organization lets it in, so it is nobody's agent.
                    let added = rtk_sdk::AddedAgent {
                        agent_of: None,
                        may_add_agents,
                        asked_by: None,
                    };
                    endpoint
                        .issue_operators_agent_ticket(recipient, lifetime, added)
                        .await
                        .map_err(domain)?
                }
                (Ok(_), ..) => {
                    let (kind, custody) = ticket_principal(principal)?;
                    endpoint
                        .issue_enrollment_ticket(recipient, kind, custody, lifetime)
                        .await
                        .map_err(domain)?
                }
                // A member brings in its own agents, for as long as the authority sets.
                (Err(_), TicketPrincipal::Agent, None) => {
                    crate::parent_ticket::request(runtime, recipient, may_add_agents).await?
                }
                (Err(error), ..) => return Err(error),
            };
            completed(
                operation,
                EnrollmentResult {
                    ticket: Some(artifact(&grant, "enrollment ticket")?),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::PresentTicket {
            ticket,
            recipient,
            confirmation,
            authentication,
        } => {
            let ticket = ticket
                .decode()
                .map_err(|_| Error::malformed("enrollment ticket"))?;
            let first = FirstDevice {
                recipient,
                confirmation,
                authentication,
            };
            match present(runtime, ticket, first).await? {
                TicketPresented::Ceremony(proposal) => first_device_ceremony(proposal),
                TicketPresented::Presentation(presentation) => completed(
                    operation,
                    EnrollmentResult {
                        presentation: Some(artifact(&*presentation, "ticket presentation")?),
                        ..result(runtime)
                    },
                ),
            }
        }
        EnrollLink::RedeemLink {
            link,
            recipient,
            confirmation,
            authentication,
        } => {
            let first = FirstDevice {
                recipient,
                confirmation,
                authentication,
            };
            redeem_link(runtime, context, link, first).await
        }
        EnrollLink::RedeemTicket { claim } => {
            let claim = claim
                .decode()
                .map_err(|_| Error::malformed("ticket claim"))?;
            let authority = org_authority(runtime).await?;
            let client = runtime.sequencer().await?;
            // A re-issuance ticket redeems once the re-issuance it carries out stood unvetoed
            // through its objection window, as the replaced principal's journal now says.
            let reissue = endpoint
                .reissued_by(claim.presentation.proof.ticket)
                .await
                .map_err(domain)?;
            if let Some((previous, _)) = &reissue {
                endpoint
                    .authority_sync(
                        &client,
                        authority_access(endpoint, &authority, *previous).await?,
                    )
                    .await
                    .map_err(domain)?;
            }
            let approval = endpoint
                .redeem_enrollment_ticket(claim, authority.clone())
                .await
                .map_err(|error| match error {
                    rtk_sdk::SdkError::Identity(rtk_identity::IdentityError::TicketNotUsable) => {
                        Error::refused(Outcome::NotAdmitted, TICKET_REFUSED)
                    }
                    other => domain(other),
                })?;
            let principal = approval.credential.statement.principal_id;
            publish_principal(endpoint, &client, &authority, principal, None).await?;
            if let Some((previous, _)) = reissue {
                reissued(endpoint, &client, &authority, previous, &approval).await?;
            }
            completed(
                operation,
                EnrollmentResult {
                    approval: Some(artifact(&approval, "enrollment approval")?),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::RecoverDevice { principal } => {
            let request = rtk_identity::RecoveryRequest {
                principal,
                device: runtime.device(),
                device_key: endpoint.device_key(),
            };
            completed(
                operation,
                EnrollmentResult {
                    handover: Some(
                        data_encoding::BASE64.encode(&rtk_codec::to_vec(&request).map_err(domain)?),
                    ),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::RecoverWithKey {
            certificate,
            rotation,
        } => {
            let certificate = certificate
                .decode()
                .map_err(|_| Error::malformed("recovered device certificate"))?;
            let rotation = rotation
                .decode()
                .map_err(|_| Error::malformed("recovery signer rotation"))?;
            let admission = endpoint
                .prepare_recovery_admission(certificate, rotation, None)
                .await
                .map_err(domain)?;
            if let Some(approval) = admit_elsewhere(runtime, &admission).await? {
                return install(runtime, shutdown, approval).await;
            }
            completed(
                operation,
                EnrollmentResult {
                    admission: Some(artifact(&admission, "recovery admission")?),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::AdmitRecovery { admission } => {
            let admission = admission
                .decode()
                .map_err(|_| Error::malformed("recovery admission"))?;
            let principal = admission.certificate.statement.principal;
            let rotation = admission.rotation.clone();
            // The person's own device reads no broker, so what it needs comes with the approval.
            let own_device = admission.controllers.is_some();
            if own_device {
                crate::recovery::offered()?;
            }
            let own_principal = principal == runtime.principal();
            if own_principal {
                let client = runtime.sequencer().await?;
                endpoint.sync_identity(&client).await.map_err(domain)?;
            }
            let check_room = async || {
                if own_device {
                    crate::device_handover::check_room(
                        runtime,
                        principal,
                        admission.certificate.statement.device,
                        true,
                    )
                    .await?;
                }
                Ok::<_, Error>(())
            };
            let approval = if own_principal && org_authority(runtime).await.is_err() {
                check_room().await?;
                match admit_elsewhere(runtime, &admission).await? {
                    Some(approval) => {
                        // It was announced just now, and what is said below goes by the journal.
                        let client = runtime.sequencer().await?;
                        endpoint.sync_identity(&client).await.map_err(domain)?;
                        approval
                    }
                    None => {
                        return completed(
                            operation,
                            EnrollmentResult {
                                admission: Some(artifact(&admission, "recovery admission")?),
                                note: Some("The recovery is not announced yet, so keep both recovery codes. Whoever enrolled you runs `rtk enroll --admit-recovery` with this admission. That announces it: the new code counts from then on, and the 72 hours for an objection begin. What it prints goes to the new device.".into()),
                                ..result(runtime)
                            },
                        );
                    }
                }
            } else {
                // The principal's journal is read first: a re-issuance that ended it refuses this.
                let (authority, client, _) = authority_for(runtime, principal).await?;
                check_room().await?;
                let approval = endpoint
                    .admit_recovered_device(admission, authority.verifying_key())
                    .await
                    .map_err(domain)?;
                if own_principal {
                    publish_with(endpoint, &client, Some(&authority), false).await?;
                } else {
                    publish_principal(endpoint, &client, &authority, principal, None).await?;
                }
                approval
            };
            let announced = if endpoint
                .recovery_rotation_current(principal, rotation)
                .await
                .map_err(domain)?
            {
                ANNOUNCED
            } else {
                EARLIER_CODE
            };
            let (handover, note) = if own_device {
                let (handover, note) = crate::recovery::admitted(runtime, &approval).await?;
                (
                    Some(handover),
                    format!("{announced} {} {note}", crate::recovery::RECOVERY_CONSENT),
                )
            } else {
                (
                    None,
                    format!(
                        "{announced} Tell the person recovering this account the following. {}",
                        crate::recovery::RECOVERY_CONSENT
                    ),
                )
            };
            completed(
                operation,
                EnrollmentResult {
                    approval: Some(artifact(&approval, "recovery approval")?),
                    note: Some(note),
                    ..match handover {
                        Some(text) => crate::device_handover::begin(runtime, text)?,
                        None => result(runtime),
                    }
                },
            )
        }
        EnrollLink::RecoverySetup { recipient } => {
            let proposal = endpoint
                .prepare_recovery_handoff_to(rtk_crypto::X25519Public::from_bytes(recipient))
                .await
                .map_err(domain)?;
            reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                Some("PRD §4.6, §20.1: confirm releasing the recovery code on a separated channel"),
            )
        }
        EnrollLink::RecoveryCode { confirmation } => {
            require_recorded_code(runtime).await?;
            let confirmation = confirmation
                .decode()
                .map_err(|_| Error::malformed("ceremony confirmation"))?;
            let sealed = endpoint
                .seal_recovery_handoff(confirmation)
                .await
                .map_err(domain)?;
            completed(
                operation,
                EnrollmentResult {
                    recovery_code: Some(artifact(&sealed, "recovery code")?),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::Reestablish {
            principal,
            controller_set,
        } => {
            let set = controller_set
                .decode()
                .map_err(|_| Error::malformed("controller set"))?;
            let (authority, client, access) = authority_for(runtime, principal).await?;
            // Only a contested set is re-established, and only to a later version of it.
            let state = endpoint.identity_events(principal).await.map_err(domain)?;
            // An objection to a recovery is settled here only for somebody else: an agent on the
            // machine of an org's founder could otherwise object and then establish keys of its own.
            let settles = principal != runtime.principal() && state.contested_recovery().is_some();
            if !state.contested() && !settles {
                return reported(
                    operation,
                    Outcome::PolicyDenied,
                    None,
                    Some("PRD §4.6, §12.9: only a contested controller set is re-established"),
                );
            }
            if state
                .controller_set
                .as_ref()
                .is_none_or(|held| set.version() <= held.version())
            {
                return Err(Error::refused(Outcome::Malformed, "controller set version"));
            }
            let record = authority_announcement(
                endpoint,
                &authority,
                principal,
                rtk_identity::RecoveryEventKind::ControllerSetReestablished,
                None,
                Some(set),
            )
            .await?;
            let notice = endpoint
                .authority_submit(&client, access, record)
                .await
                .map_err(domain)?;
            // It takes effect after its objection window, shown and vetoed under this proposal.
            completed(
                operation,
                EnrollmentResult {
                    proposal: recovery_proposal(endpoint, &notice).await?,
                    ..result(runtime)
                },
            )
        }
        EnrollLink::AuthorityVeto {
            principal,
            proposal,
        } => {
            let (authority, client, access) = authority_for(runtime, principal).await?;
            let state = endpoint.identity_events(principal).await.map_err(domain)?;
            let change = state
                .pending()
                .find(|record| rtk_sdk::proposal_id(&record.digest) == proposal)
                .ok_or_else(|| Error::refused(Outcome::NotFound, "pending change"))?
                .digest;
            let identity = endpoint.identity().await.map_err(domain)?;
            let veto = Signed::sign(
                rtk_identity::IdentityAuthorityVeto { principal, change },
                &authority,
            )
            .map_err(domain)?;
            endpoint
                .authority_submit(
                    &client,
                    access,
                    rtk_identity::IdentityRecord::AuthorityVeto {
                        veto,
                        authority: identity.authority,
                    },
                )
                .await
                .map_err(domain)?;
            // Only a one-key set's change is the authority's to veto; any other stands.
            let vetoed = endpoint
                .identity_events(principal)
                .await
                .map_err(domain)?
                .statements
                .iter()
                .any(|record| {
                    record.digest == change && record.state == rtk_identity::StatementState::Vetoed
                });
            if !vetoed {
                return reported(operation, Outcome::PolicyDenied, None, None);
            }
            completed(
                operation,
                EnrollmentResult {
                    proposal: Some(proposal),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::AcknowledgeReissue { principal, event } => {
            use rtk_sdk::identity_ops::ReissueAcknowledgment;
            match endpoint
                .acknowledge_reissue(principal, event)
                .await
                .map_err(domain)?
            {
                ReissueAcknowledgment::Pending(proposal) => reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal),
                    Some(
                        "Read the re-issue and confirm on a separate device. The objection window is unchanged.",
                    ),
                ),
                ReissueAcknowledgment::Seen(at) => completed(
                    operation,
                    EnrollmentResult {
                        note: Some(format!(
                            "Re-issue {event} acknowledged on this endpoint at {}.",
                            at.rfc3339()
                        )),
                        ..result(runtime)
                    },
                ),
            }
        }
        EnrollLink::Reissue {
            principal,
            recipient,
            kind,
        } => {
            if principal == runtime.principal() {
                return Err(Error::denied("re-issue of the authority's own principal"));
            }
            let (kind, custody) = ticket_principal(kind)?;
            // The original identity may have ended while the grant was in transit.
            // The SDK checks that only the same authorized replacement can continue.
            let (authority, client, access) = synced_authority(runtime, principal).await?;
            let mut record = authority_announcement(
                endpoint,
                &authority,
                principal,
                rtk_identity::RecoveryEventKind::IdentityReissued,
                None,
                None,
            )
            .await?;
            let rtk_identity::IdentityRecord::Recovery { announcement, .. } = &mut record else {
                return Err(Error::malformed("re-issuance announcement"));
            };
            let grant = endpoint
                .issue_reissue_ticket(
                    rtk_crypto::X25519Public::from_bytes(recipient),
                    kind,
                    custody,
                    principal,
                    announcement.clone(),
                )
                .await
                .map_err(domain)?;
            let (_, original) = endpoint
                .reissued_by(grant.ticket.id)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::denied("retired re-issuance ticket"))?;
            let proposal = match announcement_proposal(endpoint, &original).await? {
                Some(id) => id,
                None => {
                    *announcement = original;
                    let notice = endpoint
                        .authority_submit(&client, access, record)
                        .await
                        .map_err(domain)?;
                    rtk_env::failpoint!(&format!("reissue.submitted.{principal}"))
                        .map_err(domain)?;
                    recovery_proposal(endpoint, &notice)
                        .await?
                        .ok_or_else(|| Error::denied("unverified re-issuance"))?
                }
            };
            completed(
                operation,
                EnrollmentResult {
                    proposal: Some(proposal),
                    ticket: Some(artifact(&grant, "enrollment ticket")?),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::Expel {
            principal,
            with_agents,
            stolen_since,
            keep_principal,
        } => {
            let authority = org_authority(runtime).await?;
            let agents = if with_agents || stolen_since.is_some() {
                let since = stolen_since.filter(|_| !with_agents);
                endpoint
                    .agents_through(principal, since)
                    .await
                    .map_err(domain)?
            } else {
                Vec::new()
            };
            // Whoever holds a ticket the thief got could still come in. Ending one takes back
            // nothing that anybody has, so it waits for no confirmation.
            let withdrawn = if with_agents || stolen_since.is_some() {
                let since = stolen_since.filter(|_| !with_agents);
                endpoint
                    .withdraw_tickets_for(principal, since)
                    .await
                    .map_err(domain)?
            } else {
                0
            };
            let tickets = match withdrawn {
                0 => String::new(),
                n => format!(
                    " Open invitations for agents of {principal} that nobody can use any more: {n}."
                ),
            };
            if keep_principal && agents.is_empty() {
                if withdrawn > 0 {
                    return completed(
                        operation,
                        EnrollmentResult {
                            note: Some(format!("Nobody had to be expelled.{tickets}")),
                            ..result(runtime)
                        },
                    );
                }
                return Err(Error::refused(
                    Outcome::NotFound,
                    "no agent came in through this principal in that time that is still a member",
                ));
            }
            if principal == runtime.principal() && !keep_principal {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the operator's own identity runs this organization",
                ));
            }
            let mut expelled = agents.clone();
            if !keep_principal {
                expelled.insert(0, principal);
            }
            let mut decided = true;
            for who in &expelled {
                decided &= endpoint.expulsion_decided(*who).await.map_err(domain)?;
            }
            if !crate::api::by_administrator() && !decided {
                let proposal = endpoint
                    .prepare_identity_decision(rtk_sdk::identity_ops::IdentityDecision::Expel {
                        member: principal,
                        agents,
                        stays: keep_principal,
                    })
                    .await
                    .map_err(domain)?;
                return reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal),
                    Some(&format!(
                        "Nobody is expelled yet.{tickets} Read what will happen with `rtk confirm {proposal}` and confirm it with the code that prints. If a device of yours decides for this installation, confirm it there."
                    )),
                );
            }
            for who in &expelled {
                expel(runtime, &authority, *who).await?;
            }
            // Whoever is left may be what a thief brought in, so the operator reads of them.
            let left = match endpoint.agents_through(principal, None).await {
                Ok(left) => left,
                Err(error) => {
                    rtk_env::log::failure(rtk_env::log::Step::Enrollment, &error.outcome());
                    Vec::new()
                }
            };
            let named = |of: &[rtk_types::PrincipalId]| {
                let ids: Vec<_> = of.iter().map(ToString::to_string).collect();
                ids.join(", ")
            };
            let mut note = format!(
                "Expelled: {}.{tickets} The server takes nothing from them and gives them nothing any more. They keep what they received before. In each of their spaces a member who may remove them does so by itself, within minutes of being online. `rtk space get` lists who still has to leave.",
                named(&expelled)
            );
            if !left.is_empty() {
                note.push_str(&format!(
                    " Agents that came in through {principal} and are still members: {}. End them together with `rtk enroll --expel {principal} --with-agents --keep-principal`.",
                    named(&left)
                ));
            }
            completed(
                operation,
                EnrollmentResult {
                    note: Some(note),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::EndProbation {
            principal,
            with_agents,
        } => {
            let authority = org_authority(runtime).await?;
            let agents_on_probation = async || -> Result<Vec<rtk_types::PrincipalId>> {
                let on_probation = endpoint.members_on_probation().await.map_err(domain)?;
                let mut agents = endpoint
                    .agents_through(principal, None)
                    .await
                    .map_err(domain)?;
                agents.retain(|agent| on_probation.contains_key(agent));
                Ok(agents)
            };
            let mut members = vec![principal];
            if with_agents {
                members.extend(agents_on_probation().await?);
            }
            if !crate::api::by_administrator() {
                let proposal = endpoint
                    .prepare_identity_decision(
                        rtk_sdk::identity_ops::IdentityDecision::EndProbation { members },
                    )
                    .await
                    .map_err(domain)?;
                return reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal),
                    Some(&format!(
                        "Nothing changed yet. Read what will happen with `rtk confirm {proposal}` and confirm it with the code that prints. If a device of yours decides for this installation, confirm it there."
                    )),
                );
            }
            endpoint
                .end_probation(members.clone())
                .await
                .map_err(domain)?;
            let client = runtime.sequencer().await?;
            for member in &members {
                settle_probation(endpoint, &client, &authority, *member).await?;
            }
            let ended: Vec<_> = members.iter().map(ToString::to_string).collect();
            let mut note = format!("No longer on probation: {}.", ended.join(", "));
            let left = agents_on_probation().await?;
            if !left.is_empty() {
                let left: Vec<_> = left.iter().map(ToString::to_string).collect();
                note.push_str(&format!(
                    " Agents that came in through {principal} are still on it: {}. End it for them too with `rtk enroll --end-probation {principal} --with-agents`.",
                    left.join(", ")
                ));
            }
            completed(
                operation,
                EnrollmentResult {
                    note: Some(note),
                    ..result(runtime)
                },
            )
        }
        EnrollLink::Tickets { withdraw } => {
            let withdraw = withdraw
                .map(|id| {
                    data_encoding::HEXLOWER_PERMISSIVE
                        .decode(id.as_bytes())
                        .ok()
                        .and_then(|id| id.try_into().ok())
                        .map(rtk_identity::EnrollmentTicketId)
                        .ok_or_else(|| Error::malformed("invitation ID"))
                })
                .transpose()?;
            open_tickets(runtime, withdraw).await
        }
        EnrollLink::CancelTicket { ticket } => {
            let ticket = ticket
                .decode()
                .map_err(|_| Error::malformed("enrollment ticket"))?;
            // A member's ticket is held by the organization that issued it.
            if org_authority(runtime).await.is_err() {
                return open_tickets(runtime, Some(ticket.id)).await;
            }
            let reissue = endpoint.reissued_by(ticket.id).await.map_err(domain)?;
            match endpoint
                .cancel_enrollment_ticket(ticket.id)
                .await
                .map_err(domain)?
            {
                None => completed(
                    operation,
                    EnrollmentResult {
                        note: Some(match reissue {
                            Some((previous, _)) => format!(
                                "Nobody can enroll with this invitation any more. To finish the re-issue of {previous}, repeat the request with the intended kind and recipient key. The original objection window and any veto still count."
                            ),
                            None => "Nobody can enroll with this invitation any more.".into(),
                        }),
                        ..result(runtime)
                    },
                ),
                Some(principal) => reported(
                    operation,
                    Outcome::PolicyDenied,
                    None,
                    Some(&format!(
                        "{principal} enrolled with this invitation already"
                    )),
                ),
            }
        }
        EnrollLink::SubmitClaim { claim } => {
            let claim = claim
                .decode()
                .map_err(|_| Error::malformed("ticket claim"))?;
            let approval = redeem_remotely(runtime, &claim).await?;
            install(runtime, shutdown, approval).await
        }
        EnrollLink::Install { approval } => {
            let approval: rtk_identity::LinkApproval = approval
                .decode()
                .map_err(|_| Error::malformed("link approval"))?;
            if approval.certificate.statement.client_class != class {
                return Err(Error::denied(
                    "This certificate was approved for a different client class.",
                ));
            }
            install(runtime, shutdown, approval).await
        }
    }
}

/// The invitations still open, after `withdraw` ended.
async fn open_tickets(
    runtime: &EndpointRuntime,
    withdraw: Option<rtk_identity::EnrollmentTicketId>,
) -> Result<Value> {
    let answer = crate::parent_ticket::open(runtime, withdraw).await?;
    if let Some(principal) = answer.used_by {
        return reported(
            OperationId::Enroll,
            Outcome::PolicyDenied,
            None,
            Some(&format!(
                "{principal} enrolled with this invitation already"
            )),
        );
    }
    let open: Vec<_> = answer
        .open
        .into_iter()
        .map(|ticket| rtk_api::dto::OpenInvitation {
            id: data_encoding::HEXLOWER.encode(&ticket.id.0),
            human: ticket.mode == rtk_identity::EnrollmentMode::HumanFirstDevice,
            parent: ticket.parent,
            issued_at: ticket.issued_at,
            expires: ticket.expires,
            usable: ticket.stands,
        })
        .collect();
    let note = match (withdraw.is_some(), open.is_empty()) {
        (true, _) => "Nobody can enroll with this invitation any more.",
        (false, true) => "No invitation is open.",
        (false, false) => "Cancel one with `rtk enroll --cancel-ticket ID`.",
    };
    completed(
        OperationId::Enroll,
        EnrollmentResult {
            open_tickets: Some(open),
            note: Some(note.into()),
            ..result(runtime)
        },
    )
}

/// Take on the identity `approval` returns.
async fn install(
    runtime: &EndpointRuntime,
    shutdown: &CancellationToken,
    approval: rtk_identity::LinkApproval,
) -> Result<Value> {
    let linked = matches!(approval.certificate.statement.admitted_by, rtk_proto::Admitter::Device(by) if by != runtime.device());
    let credential = take_on(runtime, shutdown, approval).await?;
    completed(
        OperationId::Enroll,
        EnrollmentResult {
            note: linked.then(|| "Linked. This daemon stops. Restart it with `rtk daemon run`, then run `rtk up` for your note-to-self. Other spaces need their own invitations.".into()),
            credential: Some(credential),
            ..result(runtime)
        },
    )
}

/// Veto a pending controller change or open recovery event: as this device, or with the
/// recovery signer's veto a native recovery client signed (§4.6, §12.9).
pub(crate) async fn veto(
    runtime: &EndpointRuntime,
    proposal: ProposalId,
    recovery: Option<Rce<Signed<rtk_identity::RecoveryControllerVeto>>>,
) -> Result<Value> {
    let operation = OperationId::IdentityVeto;
    let endpoint = runtime.endpoint();
    if recovery.is_none() {
        let objected = async {
            let client = runtime.sequencer().await?;
            endpoint.sync_identity(&client).await.map_err(domain)?;
            require_objector(runtime, proposal).await?;
            endpoint
                .veto_as_device(&client, proposal)
                .await
                .map_err(domain)
        };
        match objected.await {
            Ok(()) => {}
            // A recovered device may have removed this one: the broker still takes its objection.
            Err(error) if crate::appeal::may_be_removed(&error.outcome()) => {
                let read = crate::appeal::read(runtime).await;
                require_objector(runtime, proposal).await?;
                crate::appeal::object(runtime, proposal, read, error).await?;
            }
            Err(error) => return Err(error),
        }
        return reported(operation, Outcome::DurablyQueued, None, None);
    }
    let client = runtime.sequencer().await?;
    endpoint.sync_identity(&client).await.map_err(domain)?;
    match recovery {
        None => {}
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

/// On an installed service, an objection to a recovery is root's or the person's own device's
/// (§4.6, §17.5): it stops for good whoever recovered from deciding, and the operator's credential is
/// their agents' too.
async fn require_objector(runtime: &EndpointRuntime, proposal: ProposalId) -> Result<()> {
    if !runtime.is_installed() || crate::api::by_administrator() {
        return Ok(());
    }
    let recovery = crate::appeal::open(runtime)
        .await?
        .iter()
        .any(|(record, _)| crate::appeal::proposal(record) == Some(proposal));
    if recovery {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            crate::service::administrator!(
                " objects to a recovery on a system install: ",
                "device object --service NAME --proposal ID",
                "; or your own device does, with `rtkd recovery object`"
            ),
        ));
    }
    Ok(())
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
    record: &rtk_identity::RevocationRecord,
    key: &rtk_proto::ControllerKeyId,
    suspect: &[rtk_explain::explain::SuspectAction],
) -> Result<Vec<String>> {
    let mut actions: Vec<_> = suspect
        .iter()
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
                        "quarantine the decision and check any recorded use"
                    }
                }
            )
        })
        .collect();
    if let Some(since) = record.compromised_since {
        for entry in endpoint.controller_actions().await.map_err(domain)? {
            if !entry.signers.contains(key) || entry.at < since || entry.at > record.sequenced_at {
                continue;
            }
            let action = match entry.action {
                rtk_explain::explain::ControllerUse::Approval { request } => {
                    format!("approval of request {request}")
                }
                rtk_explain::explain::ControllerUse::Reveal {
                    handle,
                    generation,
                    device,
                } => format!(
                    "reveal of {handle} generation {} to device {device}",
                    generation.0
                ),
            };
            actions.push(format!(
                "{action} in space {} at sequence {} (time {}), already acted on",
                entry.space,
                entry.sequence.0,
                entry.at.as_millis()
            ));
        }
    }
    Ok(actions)
}
