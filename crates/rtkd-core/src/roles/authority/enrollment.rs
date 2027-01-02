//! Native pre-admission device-code exchange (PRD §4.2, spec 02 T-ENR-5).
use super::{
    Authority, AuthorityFailure, AuthorityRequest, AuthorityResponse, FileKeyStore, JournalApplier,
    JournalStore, RequesterKey, Secret, dispatch, opaque, protocol,
};
use crate::{Error, Result as DaemonResult, endpoint::EndpointRuntime};
use rtk_crypto::KeyStore;
use rtk_identity::{EnrollmentProof, EnrollmentTicketId};
use rtk_proto::{Frame, FrameBody, Signed};
use rtk_types::HasOutcome;
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
pub(crate) mod approval;
#[cfg(feature = "opaque")]
pub(crate) mod backup;
mod broker;
mod journal;
pub use approval::approve_device_code;
pub use broker::enrollment_broker;
pub(crate) use broker::relay;
pub use journal::JournalNews;
pub(super) use journal::{Journals, journal};

/// Private IPC discriminator followed by the broker-derived quota identity and a native frame.
/// Local API frames are restricted to discriminators 0 and 1.
pub(super) const BROKER: u8 = 2;

pub(super) const STANDING: u8 = 3;

pub(super) const LISTING: u8 = 4;

pub(super) const JOURNAL: u8 = 5;

/// The record of an active device. `not-found` for a principal this authority never enrolled, who may
/// be a partner's.
pub(super) async fn standing<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    query: &[u8],
) -> Result<rtk_authority::PrincipalRecord, AuthorityFailure> {
    if service.is_fail_closed() {
        return Err(AuthorityFailure::of(Outcome::TargetUnavailable));
    }
    let (principal, device): (PrincipalId, rtk_types::DeviceId) =
        rtk_codec::from_slice(query).map_err(|_| AuthorityFailure::of(Outcome::Malformed))?;
    let record = match service.principal(principal).await {
        Err(error) if error.outcome() == Outcome::NotAdmitted => {
            return Err(AuthorityFailure::of(Outcome::NotFound));
        }
        record => record?,
    };
    if record.revoked
        || record.revoked_devices.contains(&device)
        || !record
            .devices
            .iter()
            .any(|cert| cert.statement.device == device)
    {
        return Err(AuthorityFailure::of(Outcome::NotAdmitted));
    }
    Ok(record)
}

/// The announcement of every recovery this authority admitted for the principal of `record`, for
/// whoever is given its KT entry (§4.6).
fn announcements(record: &rtk_authority::PrincipalRecord) -> Vec<rtk_identity::IdentityRecord> {
    record
        .recoveries
        .iter()
        .filter_map(rtk_authority::Recovery::notice)
        .collect()
}

/// What the broker's session checks should know of a principal it does not list yet.
pub(super) async fn listing<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    query: &[u8],
) -> Result<AuthorityResponse, AuthorityFailure> {
    let record = standing(service, query).await?;
    let principal = record.enrollment.credential.statement.principal_id;
    let rtk_kt::LookupResult::Found(lookup) = service
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await?
    else {
        return Err(AuthorityFailure::of(Outcome::NotAdmitted));
    };
    Ok(AuthorityResponse::Listing {
        authority: Box::new(service.configuration().authority.clone()),
        entry: Box::new(lookup.entry),
        recoveries: announcements(&record),
    })
}

/// Public enrollment and device operations. Operator commands stay on the local API.
#[derive(Serialize, Deserialize)]
enum Step {
    AgentTicket(Box<Signed<rtk_identity::AgentTicketRequest>>),
    OpenTickets(Box<Signed<rtk_identity::OpenTicketsRequest>>),
    Agent(Box<rtk_identity::TicketClaim>),
    Human(Box<rtk_identity::TicketClaim>),
    Begin(PrincipalId),
    Prove(EnrollmentTicketId, Box<EnrollmentProof>),
    Poll(Signed<rtk_authority::DeviceCodePoll>),
    Select(Box<Signed<rtk_authority::CodeSelection>>),
    Confirm(
        EnrollmentTicketId,
        Box<Signed<rtk_proto::CeremonyConfirmation>>,
        Box<Signed<rtk_proto::DeviceCertificate>>,
    ),
    /// What an enrolled device states of itself, for the org's declaration of it (§12.1, §12.9),
    /// and its custodian, for KT (§25 F2).
    Declare(
        Box<Signed<rtk_identity::DeviceStanding>>,
        Option<Box<Signed<rtk_identity::DeviceCustodian>>>,
    ),
    /// The recovery signer an enrolled first device made, before it is needed (§4.6).
    RecoverySigner(Box<Signed<rtk_identity::RecoveryBinding>>),
    /// Compare without registering. A linked or restored device must never
    /// register a signer just because it learned it from the journal.
    CheckRecoverySigner(Box<Signed<rtk_identity::RecoveryBinding>>),
    /// The admission a new device made with its principal's recovery code.
    Recover(Box<rtk_identity::RecoveryAdmission>),
    /// The credential of a principal as it stands (§4.1). Anybody may ask, because a member whose
    /// credential lapsed has nothing left to prove itself with, and the answer says what KT says.
    Credential(PrincipalId),
    RenewConsent(Box<Signed<rtk_proto::ConsentRenewal>>),
    /// A device redeems the org's ticket for an agent the org manages, and the org admits it by
    /// itself (§4.2). The bearer secret is the private part.
    Redeem(PrincipalId, Box<EnrollmentProof>),
    Contradiction(Box<Signed<rtk_sdk::ContradictionNotice>>),
}
impl FrameBody for Step {
    const CAP: &'static str = "identity.device-code";
    const OP: &'static str = "enroll";
}

pub(super) async fn answer<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    sessions: &mut opaque::Sessions,
    journals: &mut Journals,
    remote: &[u8],
) -> Result<(AuthorityResponse, Option<Secret>), AuthorityFailure> {
    let malformed = || AuthorityFailure::of(Outcome::Malformed);
    let (peer, bytes) = remote.split_first_chunk::<32>().ok_or_else(malformed)?;
    let (frame, secret) = protocol::unframe::<Frame>(bytes)?;
    if service.is_fail_closed() {
        return Err(AuthorityFailure::of(Outcome::TargetUnavailable));
    }
    if frame.is::<opaque::OpaqueOperation>() {
        let op = frame
            .open::<opaque::OpaqueOperation>()
            .map_err(|_| malformed())?;
        if !op.is_backup() {
            return Err(AuthorityFailure::of(Outcome::PolicyDenied));
        }
        return Ok(sessions
            .call(service, op, secret, RequesterKey::from_bytes(*peer))
            .await?);
    }
    if bytes.len() > rtk_broker::ENROLLMENT_REQUEST_BYTES {
        return Err(malformed());
    }
    let step = frame.open::<Step>().map_err(|_| malformed())?;
    // Which code admits a device, and where the controllers are, only the journal says.
    let parent = match &step {
        Step::AgentTicket(asked) => Some((asked.statement.parent, asked.statement.device)),
        Step::OpenTickets(asked) => Some((asked.statement.parent, asked.statement.device)),
        Step::Agent(claim) => Some(
            service
                .agent_parent(claim.presentation.proof.ticket)
                .await?,
        ),
        _ => None,
    };
    let rests_on = match &step {
        Step::Recover(admission) => Some(admission.certificate.statement.principal),
        Step::Declare(standing, _) => Some(standing.statement.principal),
        Step::RenewConsent(request) => Some(request.statement.principal),
        _ => parent.map(|(id, _)| id),
    };
    if let Some(principal) = rests_on
        && journals.read(principal).is_none()
        && !service.principal(principal).await?.revoked
    {
        return Ok((AuthorityResponse::Unread(principal), None));
    }
    if let Some((principal, device)) = parent {
        let denied = || AuthorityFailure::of(Outcome::NotAdmitted);
        if secret.is_some() {
            return Err(malformed());
        }
        let entries = journals.read(principal).ok_or_else(denied)?;
        if let Some(state) = journal::standing(service, principal, entries).await?
            && !state.active.contains(&device)
        {
            return Err(denied());
        }
    }
    let request = match step {
        Step::AgentTicket(asked) => {
            let bearer = rtk_authority::EnrollmentBearer::generate(&mut rand_core::OsRng);
            let grant = service
                .issue_agent_ticket(*asked, &mut bearer.rng())
                .await?;
            return Ok((AuthorityResponse::AgentTicket(Box::new(grant)), None));
        }
        Step::OpenTickets(asked) => {
            let tickets = service.member_tickets(*asked).await?;
            return Ok((AuthorityResponse::OpenTickets(tickets), None));
        }
        Step::Agent(claim) => {
            let result = service.enroll_agent(*claim, verifier()?).await?;
            return admission(service, result, None).await;
        }
        Step::Human(claim) => {
            if secret.is_some() {
                return Err(malformed());
            }
            let rendering = rtk_sdk::presentation_rendering(&claim.presentation)
                .map_err(super::domain)?
                .ok_or_else(malformed)?;
            let result = service
                .enroll_first_device(*claim, rendering, verifier()?)
                .await?;
            return admission(service, result, None).await;
        }
        Step::Redeem(principal, proof) => {
            let device = (proof.device, proof.device_key);
            let token = super::bearer(secret)?.token()?;
            let result = match service.enroll_by_link(token, *proof).await {
                Ok(result) => result,
                // A lost answer spends the ticket. Only replay the original admission and
                // its signed status, never create probation from a caller's device claim.
                Err(error) => {
                    let Ok(record) = service.principal(principal).await else {
                        return Err(error.into());
                    };
                    let certificate = &record.enrollment.certificate.statement;
                    if (certificate.device, certificate.device_key) != device {
                        return Err(error.into());
                    }
                    record.enrollment
                }
            };
            let status = service
                .link_status(result.credential.statement.principal_id)
                .await?
                .ok_or_else(|| AuthorityFailure::of(Outcome::NotAdmitted))?;
            return admission(service, result, Some(status)).await;
        }
        Step::Declare(standing, custodian) => {
            return declare(
                service,
                journals,
                *standing,
                custodian.map(|custodian| *custodian),
            )
            .await
            .map(|response| (response, None));
        }
        Step::RenewConsent(request) => {
            let principal = request.statement.principal;
            let denied = || AuthorityFailure::of(Outcome::NotAdmitted);
            let entries = journals.read(principal).ok_or_else(denied)?;
            if let Some(state) = journal::standing(service, principal, entries).await? {
                let managed = service.org_managed_controllers(principal).await?;
                if !state.active.contains(&request.statement.device)
                    || state.controllers.is_some_and(|set| set != managed)
                {
                    return Err(denied());
                }
            }
            let receipt = service.renew_consent(*request).await?;
            return Ok((AuthorityResponse::Reissued(Box::new(receipt)), None));
        }
        Step::Credential(principal) => {
            return certified(service, principal)
                .await
                .map(|response| (response, None));
        }
        Step::Recover(admission) => {
            // What is said of the principal's devices rests on the recovery from now on.
            journals.judge_again(admission.certificate.statement.principal);
            return recover(service, *admission)
                .await
                .map(|response| (response, None));
        }
        Step::CheckRecoverySigner(binding) => {
            let principal = binding.statement.principal;
            let record = service.principal(principal).await?;
            binding
                .verify(&record.enrollment.certificate.statement.device_key)
                .map_err(|_| AuthorityFailure::of(Outcome::SignatureInvalid))?;
            let history = service.device_history(principal).await?;
            let registered = history
                .first_code
                .or(record.first_recovery_key())
                .ok_or_else(|| AuthorityFailure::of(Outcome::PolicyInputStale))?;
            if registered != binding.statement.key {
                return Err(AuthorityFailure::of(Outcome::PolicyDenied));
            }
            return Ok((AuthorityResponse::Done, None));
        }
        Step::RecoverySigner(binding) => {
            // A change of the code in the journal counts from the first code on.
            journals.judge_again(binding.statement.principal);
            AuthorityRequest::BindRecoverySigner(*binding)
        }
        Step::Begin(principal) => AuthorityRequest::BeginDeviceCode(principal),
        Step::Prove(ticket, proof) => AuthorityRequest::ProveDeviceCode {
            ticket,
            proof: *proof,
        },
        Step::Contradiction(notice) => AuthorityRequest::Contradiction(notice),
        Step::Poll(poll) => AuthorityRequest::PollDeviceCode(poll),
        Step::Select(selection) => AuthorityRequest::DeviceCodeProposal(*selection),
        Step::Confirm(ticket, confirmation, certificate) => AuthorityRequest::ApproveDeviceCode {
            ticket,
            confirmation: Some(*confirmation),
            certificate: Some(*certificate),
        },
    };
    let (response, secret) = dispatch(
        service,
        sessions,
        RequesterKey::from_bytes(*peer),
        request,
        secret,
    )
    .await?;
    let result = match response {
        AuthorityResponse::DeviceCodeResult(Some(result)) => result,
        // Whoever approved a device code hears that it is done, and takes on no identity.
        response => return Ok((response, secret)),
    };
    admission(service, *result, None).await
}

fn verifier() -> Result<crate::identity::PasskeyVerifier, AuthorityFailure> {
    let (rp, origin) = crate::first_device::RELYING_PARTY;
    Ok(crate::identity::PasskeyVerifier(
        rtk_crypto::WebAuthnRelyingParty::new(rp, origin).map_err(super::domain)?,
    ))
}

async fn admission<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    result: rtk_authority::EnrollmentResult,
    status: Option<Signed<rtk_identity::PrincipalStatus>>,
) -> Result<(AuthorityResponse, Option<Secret>), AuthorityFailure> {
    // Whoever somebody on probation let in begins on it too (§13.3).
    let status = match status {
        Some(status) => Some(status),
        None => {
            service
                .link_status(result.credential.statement.principal_id)
                .await?
        }
    };
    let result = Box::new(result);
    // The archived approval survives restarts and can outlive the device's membership.
    let cert = &result.certificate.statement;
    let record = service.principal(cert.principal).await?;
    let denied = || AuthorityFailure::of(Outcome::NotAdmitted);
    if record.revoked
        || record.revoked_devices.contains(&cert.device)
        || record.enrollment != *result
    {
        return Err(denied());
    }
    let rtk_kt::LookupResult::Found(lookup) = service
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(cert.principal))
        .await?
    else {
        return Err(denied());
    };
    if !lookup.entry.devices.contains(cert)
        || !lookup
            .entry
            .credentials
            .contains(&result.credential.statement)
    {
        return Err(denied());
    }
    let checkpoint = service.kt_checkpoint().await?.ok_or_else(denied)?;
    if checkpoint.head() != &lookup.head {
        return Err(AuthorityFailure::of(Outcome::CasConflict));
    }
    Ok((
        AuthorityResponse::DeviceCodeAdmission {
            result,
            status: status.map(Box::new),
            recoveries: announcements(&record),
            authority: Box::new(record.authority_certificate),
            proof: Box::new(rtk_sdk::KtProof {
                lookup: *lookup,
                checkpoint,
            }),
        },
        None,
    ))
}

/// Admit a recovered device and answer with the identity it takes on: the principal's credential
/// and its device-set chain as this authority recorded it.
async fn recover<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    admission: rtk_identity::RecoveryAdmission,
) -> Result<AuthorityResponse, AuthorityFailure> {
    let denied = || AuthorityFailure::of(Outcome::NotAdmitted);
    if admission.controllers.is_some() {
        crate::recovery::offered()?;
    }
    let certificate = admission.certificate.clone();
    let record = service.recover_journaled(admission).await?;
    let history = service
        .device_history(certificate.statement.principal)
        .await?;
    let rtk_kt::LookupResult::Found(lookup) = service
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(
            certificate.statement.principal,
        ))
        .await?
    else {
        return Err(denied());
    };
    let checkpoint = service.kt_checkpoint().await?.ok_or_else(denied)?;
    if checkpoint.head() != &lookup.head {
        return Err(AuthorityFailure::of(Outcome::CasConflict));
    }
    let mut chain: Vec<rtk_sdk::ChainEntry> = Vec::with_capacity(record.devices.len());
    let mut spent = record.recoveries.iter();
    let mut recovery_changes = Vec::with_capacity(record.recoveries.len());
    let (mut removals, mut rotations) = (Vec::new(), Vec::new());
    let mut changes = history.changes.iter().peekable();
    // The key each device signs with at this point of the history.
    let mut keys = std::collections::BTreeMap::new();
    // The removals of devices that come later.
    let mut ahead = std::collections::BTreeMap::new();
    for held in &record.devices {
        keys.insert(held.statement.device, held.statement.device_key);
        let signer = match held.statement.admitted_by {
            rtk_proto::Admitter::RecoverySigner(_) => {
                let recovery = spent.next().ok_or_else(denied)?;
                recovery_changes.push(rtk_sdk::RecoveryChange {
                    after_certificates: chain.len() + 1,
                    signer: held.statement.device_key,
                    rotation: recovery.rotation.clone(),
                    device_signature: recovery.device_signature,
                });
                recovery.signer
            }
            rtk_proto::Admitter::OrgEnrollment(_) => record.authority_certificate.key,
            rtk_proto::Admitter::Device(admitter) => match keys.get(&admitter) {
                Some(key) => *key,
                None => {
                    lookup
                        .entry
                        .sponsored_admission()
                        .ok_or_else(denied)?
                        .statement
                        .signer
                }
            },
        };
        let evidence = if chain.is_empty() {
            rtk_identity::DeviceProof::Enrollment
        } else {
            record
                .proofs
                .get(&held.statement.device)
                .ok_or_else(denied)?
                .clone()
        };
        chain.push(rtk_sdk::ChainEntry {
            proof: evidence,
            certificate: held.clone(),
            signer,
        });
        if let Some(removal) = ahead.remove(&held.statement.device) {
            removals.push(rtk_sdk::DeviceRemoval {
                after_certificates: chain.len(),
                ..removal
            });
        }
        while let Some(placed) = changes.next_if(|placed| placed.after_certificates == chain.len())
        {
            use rtk_identity::DeviceSetChange as Change;
            let after_certificates = placed.after_certificates;
            match placed.change.clone() {
                Change::Removed { removal, signer } => {
                    let device = removal.statement.device;
                    let there = keys.contains_key(&device);
                    let removal = rtk_sdk::DeviceRemoval {
                        after_certificates,
                        removal,
                        signer,
                        signed_after: (!there).then_some(after_certificates),
                    };
                    if there {
                        removals.push(removal);
                    } else {
                        ahead.insert(device, removal);
                    }
                }
                Change::KeyRotated { rotation, .. } => {
                    keys.insert(rotation.device, rotation.new_key);
                    rotations.push(rtk_sdk::KeyRotationRecord {
                        after_certificates,
                        rotation,
                    });
                }
                Change::RecoveryRotated {
                    rotation,
                    device_signature,
                    signer,
                } => recovery_changes.push(rtk_sdk::RecoveryChange {
                    after_certificates,
                    signer,
                    rotation,
                    device_signature,
                }),
                // A certificate and the first recovery code are in the record.
                Change::Admitted { .. } | Change::RecoveryBound { .. } => return Err(denied()),
            }
        }
    }
    let signer = chain
        .iter()
        .find(|entry| entry.certificate == certificate)
        .map(|entry| entry.signer)
        .ok_or_else(denied)?;
    let recoveries = announcements(&record);
    let entry = Box::new(lookup.entry.clone());
    let recovery_key = history.first_code.or(record.first_recovery_key());
    let credential = record.enrollment.credential;
    let authority = record.authority_certificate;
    let facts = rtk_sdk::PrincipalFacts {
        credential: credential.clone(),
        authority: authority.clone(),
        chain,
        recovery_key,
        recovery_binding: history.journal_binding,
        recovery_changes,
        kt: vec![rtk_sdk::KtProof {
            checkpoint,
            lookup: *lookup,
        }],
        removals,
        rotations,
    };
    Ok(AuthorityResponse::Recovered {
        approval: Box::new(rtk_identity::LinkApproval {
            certificate,
            certificate_signer: signer,
            credential,
            authority,
            facts: rtk_codec::to_vec(&facts).map_err(super::domain)?,
        }),
        authority: Box::new(service.configuration().authority.clone()),
        entry,
        recoveries,
    })
}

/// Tell the org's authority which recovery signer this first device made, once. Until it knows,
/// losing every device leaves only re-identification.
pub(crate) async fn register_recovery(runtime: &EndpointRuntime) -> DaemonResult<()> {
    let endpoint = runtime.endpoint();
    let Some(binding) = endpoint
        .recovery_binding_owed()
        .await
        .map_err(super::domain)?
    else {
        return Ok(());
    };
    register(runtime, binding).await
}

async fn register(
    runtime: &EndpointRuntime,
    binding: Signed<rtk_identity::RecoveryBinding>,
) -> DaemonResult<()> {
    let key = binding.statement.key;
    let answer = Client::new(runtime.enrollment()?)?
        .call(Step::RecoverySigner(Box::new(binding)), None)
        .await
        .map_err(|failure| Error::refused(failure.outcome, "the recovery signer's record"))?;
    if !matches!(answer, (AuthorityResponse::Done, None)) {
        return Err(Error::malformed("the recovery signer's record"));
    }
    runtime
        .endpoint()
        .recovery_binding_recorded(key)
        .await
        .map_err(super::domain)
}

/// Confirm the initial signer independently of the journal (§4.6). A founder's broker has no
/// enrollment service and answers HTTP 404. Of an organization with an authority apart from its
/// broker that answer confirms nothing: a restored or dishonest broker gives it too.
pub(crate) async fn require_registration(runtime: &EndpointRuntime) -> DaemonResult<()> {
    let endpoint = runtime.endpoint();
    match endpoint
        .recovery_registration_matches()
        .await
        .map_err(super::domain)?
    {
        Some(true) => return Ok(()),
        Some(false) => return Err(Error::denied(crate::recovery::DIFFERENT_CODE)),
        None => {}
    }
    let Ok(provision) = runtime.enrollment() else {
        return Ok(());
    };
    // Whose log this device pins tells which it is: a founder's broker keeps the log itself, and
    // an authority apart from the broker keeps its own.
    let broker_keeps_log = endpoint.kt_trust().log_key.name() == rtk_broker::KT_KEY_NAME;
    let nobody_to_ask = |outcome: &Outcome| broker_keeps_log && *outcome == Outcome::NotFound;
    let principal = endpoint
        .identity()
        .await
        .map_err(super::domain)?
        .certificate
        .statement
        .principal;
    let binding = endpoint
        .identity_facts(principal)
        .await
        .map_err(super::domain)?
        .recovery_binding
        .ok_or_else(|| Error::refused(Outcome::PolicyInputStale, crate::recovery::UNREGISTERED))?;
    let key = binding.statement.key;
    let owed = endpoint
        .recovery_binding_owed()
        .await
        .map_err(super::domain)?;
    if let Some(own) = owed.filter(|own| own.statement.key == key) {
        match register(runtime, own).await {
            Ok(()) => return Ok(()),
            Err(error) if nobody_to_ask(&error.outcome()) => return Ok(()),
            // If the authority refused, distinguish a different registered code.
            Err(error) if error.outcome() == Outcome::PolicyDenied => {}
            Err(error) => {
                return Err(Error::refused(
                    error.outcome(),
                    crate::recovery::UNREGISTERED,
                ));
            }
        }
    }
    match Client::new(provision)?
        .call(Step::CheckRecoverySigner(Box::new(binding)), None)
        .await
    {
        Ok((AuthorityResponse::Done, None)) => endpoint
            .recovery_binding_recorded(key)
            .await
            .map_err(super::domain),
        Err(failure) if nobody_to_ask(&failure.outcome) => Ok(()),
        Err(failure) if failure.outcome == Outcome::PolicyDenied => {
            Err(Error::denied(crate::recovery::DIFFERENT_CODE))
        }
        Err(failure) => Err(Error::refused(
            failure.outcome,
            crate::recovery::UNREGISTERED,
        )),
        Ok(_) => Err(Error::malformed(crate::recovery::UNREGISTERED)),
    }
}

/// Have the org's own authority admit this recovered device, where the broker reaches one. `None`
/// where it does not: another daemon is the authority, and the admission is carried to it.
pub(crate) async fn recover_here(
    runtime: &EndpointRuntime,
    admission: &rtk_identity::RecoveryAdmission,
) -> DaemonResult<Option<rtk_identity::LinkApproval>> {
    let Ok(provision) = runtime.enrollment() else {
        return Ok(None);
    };
    match Client::new(provision)?
        .call(Step::Recover(Box::new(admission.clone())), None)
        .await
    {
        Ok((AuthorityResponse::Recovered { approval, .. }, None)) => Ok(Some(*approval)),
        Ok(_) => Err(Error::malformed("recovery approval")),
        // The broker has no such route.
        Err(failure) if failure.outcome == Outcome::NotFound => Ok(None),
        Err(failure) => match failure.history_limit {
            Some(limit) => Err(Error::Explained {
                outcome: failure.outcome,
                reason: limit.explanation(),
            }),
            None => Err(Error::refused(
                failure.outcome,
                "the organization's authority did not admit this device",
            )),
        },
    }
}

/// The credential of `principal` as the authority has it now, renewed first if that is due, with its
/// KT entry for the broker to publish.
async fn certified<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    principal: PrincipalId,
) -> Result<AuthorityResponse, AuthorityFailure> {
    let denied = || AuthorityFailure::of(Outcome::NotAdmitted);
    let record = service.renew_credential(principal).await?;
    let device = record
        .devices
        .iter()
        .map(|certificate| certificate.statement.device)
        .find(|device| !record.revoked_devices.contains(device))
        .ok_or_else(denied)?;
    let rtk_kt::LookupResult::Found(lookup) = service
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await?
    else {
        return Err(denied());
    };
    Ok(AuthorityResponse::Certified {
        recoveries: announcements(&record),
        renewal: Box::new(rtk_identity::CredentialRenewal {
            credential: record.enrollment.credential,
            authority: record.authority_certificate,
        }),
        device,
        entry: Box::new(lookup.entry),
    })
}

async fn sign_posture<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    mut posture: rtk_sdk::MemberPosture,
    keys: rtk_sdk::DeviceKeys,
) -> Result<Signed<rtk_sdk::MemberPosture>, AuthorityFailure> {
    let name = posture.device_name(keys).map_err(super::domain)?;
    let signed = service.sign_declaration(posture.principal, name).await?;
    posture
        .issued
        .as_mut()
        .ok_or_else(|| AuthorityFailure::of(Outcome::PolicyDenied))?
        .named = Some(signed);
    Ok(service.sign_declaration(posture.principal, posture).await?)
}

/// The org's declaration of a device it certified: where the keys of an org-managed set are, as
/// this deployment set them up, and otherwise what the device itself states. Its custodian is
/// published first, so that the declaration names the class KT carries.
async fn declare<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    journals: &Journals,
    standing: Signed<rtk_identity::DeviceStanding>,
    custodian: Option<Signed<rtk_identity::DeviceCustodian>>,
) -> Result<AuthorityResponse, AuthorityFailure> {
    let denied = || AuthorityFailure::of(Outcome::NotAdmitted);
    let (principal, device) = (standing.statement.principal, standing.statement.device);
    let record = service.principal(principal).await?;
    if !record
        .devices
        .iter()
        .any(|certificate| certificate.statement.device == device)
    {
        return Err(denied());
    }
    let key = service.active_device(device).await?;
    let standing = rtk_identity::DeviceStanding::verify(&standing, principal, &key)
        .map_err(|_| AuthorityFailure::of(Outcome::SignatureInvalid))?
        .clone();
    // The journal says what the principal's other devices are and which controllers are in force.
    let entries = journals.read(principal).ok_or_else(denied)?;
    let (mut records, active, in_force, settled) =
        match journal::standing(service, principal, entries).await? {
            Some(journaled) => (
                journaled.custody,
                journaled.active,
                journaled.controllers,
                Some(journaled.settled),
            ),
            None => (Default::default(), [device].into(), None, None),
        };
    // Following the journal may have removed the device or changed its key.
    if !active.contains(&device) || service.active_device(device).await? != key {
        return Err(denied());
    }
    if records.latest(device) != Some(&standing) {
        records.state(standing);
    }
    if let Some(custodian) = custodian {
        if custodian.statement.certificate.statement.device != device {
            return Err(denied());
        }
        service.publish_stated_custodian(custodian.clone()).await?;
        records.custodians.insert(device, custodian.statement);
    }
    let set = match service.org_managed_controllers(principal).await {
        Ok(set) => {
            let custody = service.org_controller_custody(principal).await?;
            records.org = Some(custody.custody.statement);
            set
        }
        Err(error) if error.outcome() == Outcome::NotFound => in_force
            .or_else(|| {
                let credential = &record.enrollment.credential.statement;
                credential.controller_set.clone()
            })
            .ok_or_else(|| AuthorityFailure::of(Outcome::SeparationRequired))?,
        Err(error) => return Err(error.into()),
    };
    // Only the verified history can establish a deciding device. A signed
    // declaration of the current role cannot erase earlier service to agents.
    let keys = settled.map(|settled| {
        rtk_sdk::DeviceKeys::from_journal(
            record.enrollment.credential.statement.kind,
            key,
            device,
            &set,
            &active,
            &records,
            &settled,
        )
    });
    let posture = rtk_sdk::MemberPosture::issue(
        principal,
        device,
        &service.configuration().authority,
        &set,
        &active,
        &records,
        keys.as_ref(),
        None,
        rtk_env::Clock::now(&rtk_env::SystemClock),
    )
    .ok_or_else(denied)?;
    let posture = match keys {
        Some(keys) => sign_posture(service, posture, keys).await?,
        None => service.sign_declaration(principal, posture).await?,
    };
    let rtk_kt::LookupResult::Found(lookup) = service
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await?
    else {
        return Err(denied());
    };
    Ok(AuthorityResponse::MemberDeclared {
        posture: Box::new(posture),
        entry: Box::new(lookup.entry),
        recoveries: announcements(&record),
    })
}

/// A separately hosted authority uses the broker's native enrollment channel.
pub(crate) async fn report_contradiction(
    runtime: &EndpointRuntime,
    notice: &Signed<rtk_sdk::ContradictionNotice>,
) -> DaemonResult<bool> {
    let answer = Client::new(runtime.enrollment()?)?
        .call(Step::Contradiction(Box::new(notice.clone())), None)
        .await;
    Ok(matches!(answer, Ok((AuthorityResponse::Done, None))))
}

struct Client {
    network: rtk_net::Network,
    destination: rtk_net::Destination,
}

impl Client {
    fn new(provision: &crate::endpoint::RemoteBrokerProvision) -> DaemonResult<Self> {
        let host = provision
            .endpoint
            .strip_prefix("wss://")
            .and_then(|u| u.strip_suffix("/v1/ws"))
            .filter(|host| !host.contains(['/', '?']))
            .ok_or_else(|| Error::malformed("device code endpoint"))?;
        let destination =
            rtk_net::Destination::parse(&format!("https://{host}/v1/enrollment/device-code"))
                .map_err(super::domain)?;
        let network = crate::endpoint::pinned_network(
            &destination,
            provision.ca.clone(),
            provision.addresses.clone(),
            None,
        )?;
        Ok(Self {
            network,
            destination,
        })
    }

    async fn call(
        &self,
        step: impl FrameBody,
        private: Option<&[u8]>,
    ) -> Result<(AuthorityResponse, Option<Secret>), AuthorityFailure> {
        let frame = Frame::wrap(0, &step).map_err(super::domain)?;
        let mut request = rtk_net::HttpRequest::new(
            http::Method::POST,
            self.destination.clone(),
            protocol::frame(&frame, private)?,
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/octet-stream"),
        );
        let response = self
            .network
            .send(
                request,
                rtk_net::Limits {
                    request_bytes: if frame.is::<opaque::OpaqueOperation>() {
                        protocol::MAX_FRAME - 33
                    } else {
                        rtk_broker::ENROLLMENT_REQUEST_BYTES
                    },
                    response_bytes: protocol::MAX_FRAME,
                    ..Default::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(super::domain)?;
        if response.status != http::StatusCode::OK {
            let outcome = match response.status {
                http::StatusCode::TOO_MANY_REQUESTS => Outcome::Overloaded,
                http::StatusCode::NOT_FOUND => Outcome::NotFound,
                http::StatusCode::CONFLICT => Outcome::CasConflict,
                _ => Outcome::TargetUnavailable,
            };
            let mut failure = AuthorityFailure::of(outcome);
            if failure.outcome == Outcome::Overloaded {
                failure.retry_after = response
                    .headers
                    .get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                    .map(rtk_types::DurationMs::from_secs);
            }
            return Err(failure);
        }
        protocol::decode_reply(&response.body)
    }
}

fn ticket_id(reference: &str) -> DaemonResult<EnrollmentTicketId> {
    let malformed = || Error::malformed("device code reference");
    if reference.len() != 32 {
        return Err(malformed());
    }
    Ok(EnrollmentTicketId(
        data_encoding::HEXLOWER
            .decode(reference.as_bytes())
            .map_err(|_| malformed())?
            .try_into()
            .map_err(|_| malformed())?,
    ))
}

pub(crate) async fn enroll(
    runtime: &EndpointRuntime,
    poll: Option<String>,
    reply: &mut rtk_api::dto::EnrollmentResult,
) -> Result<(), AuthorityFailure> {
    use data_encoding::HEXLOWER;
    let endpoint = runtime.endpoint();
    let provision = runtime.enrollment()?;
    let client = Client::new(provision)?;
    let principal = runtime.principal();
    let denied = || Error::refused(Outcome::NotAdmitted, "device code admission");
    let malformed = || Error::malformed("device code exchange");
    let id = if let Some(reference) = poll {
        let ticket = ticket_id(&reference)?;
        let key = runtime
            .identity_keys()?
            .signing_key(rtk_sdk::DEVICE_KEY)
            .map_err(super::domain)?
            .ok_or_else(denied)?;
        let signed =
            Signed::sign(rtk_authority::DeviceCodePoll { ticket }, &key).map_err(super::domain)?;
        match client.call(Step::Poll(signed), None).await? {
            (AuthorityResponse::DeviceCodeResult(None), None) => ticket,
            (
                AuthorityResponse::DeviceCodeAdmission {
                    result,
                    authority,
                    proof,
                    ..
                },
                None,
            ) => {
                // The enrollment record predates a possible rotation. Use
                // the certificate for that same issuer under our own pin.
                let root = provision.anchor.org_root().map_err(super::domain)?;
                let authority = root.certified(&authority);
                if result.certificate.statement.principal != principal
                    || result.credential.statement.org != provision.anchor.org
                    || !runtime.enrolls_as().accepts(
                        result.credential.statement.kind,
                        &result.certificate.statement.key_custody,
                    )
                    || !provision.anchor.names(authority)
                {
                    return Err(denied().into());
                }
                endpoint
                    .install_sponsored_identity(
                        result.certificate,
                        result.credential,
                        authority.clone(),
                        *proof,
                    )
                    .await
                    .map_err(super::domain)?;
                let identity = endpoint.identity().await.map_err(super::domain)?;
                reply.credential =
                    Some(rtk_api::dto::Rce::new(&identity.credential).map_err(|_| malformed())?);
                return runtime.save_bootstrap(identity).map_err(Into::into);
            }
            _ => return Err(malformed().into()),
        }
    } else {
        match endpoint.identity().await {
            Ok(_) => {
                return Err(
                    Error::refused(Outcome::PolicyDenied, "device already enrolled").into(),
                );
            }
            Err(e) if e.outcome() == Outcome::NotAdmitted => {}
            Err(e) => return Err(super::domain(e).into()),
        }
        let (AuthorityResponse::DeviceCode { ticket, user_code }, Some(secret)) =
            client.call(Step::Begin(principal), None).await?
        else {
            return Err(malformed().into());
        };
        let org = provision.anchor.org;
        if ticket.org != org
            || ticket.issuer != rtk_identity::TicketIssuer::Org(org)
            || ticket.mode != rtk_identity::EnrollmentMode::DeviceCode
            || ticket.principal != Some(principal)
            || ticket.expiry <= endpoint.now()
            || !valid_code(&user_code)
        {
            return Err(denied().into());
        }
        let token = super::EnrollmentBearer::from_bytes(&secret)
            .and_then(|bearer| bearer.token())
            .map_err(super::domain)?;
        let proof = endpoint
            .enrollment_proof(&ticket, &token)
            .map_err(super::domain)?;
        if !matches!(
            client
                .call(Step::Prove(ticket.id, Box::new(proof)), Some(&secret))
                .await?,
            (AuthorityResponse::Done, None)
        ) {
            return Err(malformed().into());
        }
        runtime.remember_ticket(&HEXLOWER.encode(&ticket.id.0))?;
        reply.code = Some(user_code);
        ticket.id
    };
    reply.pending_device_code = Some(rtk_api::dto::PendingDeviceCode {
        principal,
        ticket: HEXLOWER.encode(&id.0),
    });
    Ok(())
}

/// As a device the org's authority enrolled: ask it for the declaration it owes this device, and
/// journal it, where every device of the principal and every member of its spaces reads it.
pub(crate) async fn declaration(
    runtime: &EndpointRuntime,
    client: &rtk_sdk::BrokerClient,
    custodian_published: bool,
) -> DaemonResult<()> {
    let Some((standing, custodian)) = runtime
        .endpoint()
        .standing_owed(custodian_published)
        .await
        .map_err(super::domain)?
    else {
        return Ok(());
    };
    let answer = Client::new(runtime.enrollment()?)?
        .call(
            Step::Declare(Box::new(standing), custodian.map(Box::new)),
            None,
        )
        .await
        .map_err(|failure| Error::refused(failure.outcome, "the organization's declaration"))?;
    let (AuthorityResponse::MemberDeclared { posture, .. }, None) = answer else {
        return Err(Error::malformed("the organization's declaration"));
    };
    if posture.statement.principal != runtime.principal()
        || posture.statement.device != runtime.device()
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the organization's declaration",
        ));
    }
    runtime
        .endpoint()
        .submit_identity_record(
            client,
            rtk_identity::IdentityRecord::Posture {
                status: None,
                principal: posture.statement.principal,
                declaration: rtk_codec::to_vec(&*posture).map_err(super::domain)?,
            },
        )
        .await
        .map_err(super::domain)?;
    Ok(())
}

/// The credential of this daemon's principal as its org's authority service has it now, for a
/// device that needs no session to ask. Nothing where the org runs no such service: the daemon
/// that founded it renews its members by itself.
pub(crate) async fn credential(
    runtime: &EndpointRuntime,
) -> DaemonResult<Option<rtk_identity::CredentialRenewal>> {
    let Ok(provision) = runtime.enrollment() else {
        return Ok(None);
    };
    match Client::new(provision)?
        .call(Step::Credential(runtime.principal()), None)
        .await
    {
        Ok((AuthorityResponse::Certified { renewal, .. }, None)) => Ok(Some(*renewal)),
        Ok(_) => Err(Error::malformed("the organization's credential")),
        Err(failure) if failure.outcome == Outcome::NotFound => Ok(None),
        Err(failure) => Err(Error::refused(
            failure.outcome,
            "the organization's credential",
        )),
    }
}

/// Redeem the org's `ticket` at its enrollment service with the `bearer` secret that opens it, and
/// take on the identity it makes (§4.2). Asking again after a lost answer is safe.
pub(crate) async fn redeem_org_ticket(
    runtime: &EndpointRuntime,
    ticket: &rtk_identity::EnrollmentTicket,
    bearer: &[u8],
) -> Result<(), AuthorityFailure> {
    let endpoint = runtime.endpoint();
    let provision = runtime.enrollment()?;
    let denied = || Error::refused(Outcome::NotAdmitted, "org enrollment");
    let principal = ticket.principal.ok_or_else(denied)?;
    let proof = endpoint
        .enrollment_proof(ticket, &bearer_token(bearer)?)
        .map_err(super::domain)?;
    let client = Client::new(provision)?;
    let step = Step::Redeem(principal, Box::new(proof));
    let (
        AuthorityResponse::DeviceCodeAdmission {
            result,
            authority,
            proof,
            ..
        },
        None,
    ) = client.call(step, Some(bearer)).await?
    else {
        return Err(Error::malformed("org enrollment exchange").into());
    };
    if result.certificate.statement.principal != principal
        || result.credential.statement.org != provision.anchor.org
        || result.credential.statement.kind != rtk_proto::PrincipalKind::Agent
        || !runtime.enrolls_as().accepts(
            result.credential.statement.kind,
            &result.certificate.statement.key_custody,
        )
        || !provision.anchor.names(&authority)
    {
        return Err(denied().into());
    }
    endpoint
        .install_sponsored_identity(result.certificate, result.credential, *authority, *proof)
        .await
        .map_err(super::domain)?;
    let identity = endpoint.identity().await.map_err(super::domain)?;
    runtime.save_bootstrap(identity).map_err(Into::into)
}

pub(crate) async fn agent_ticket(
    runtime: &EndpointRuntime,
    asked: Signed<rtk_identity::AgentTicketRequest>,
) -> DaemonResult<rtk_identity::TicketGrant> {
    let provision = runtime.enrollment()?;
    let parent = asked.statement.parent;
    let (AuthorityResponse::AgentTicket(reply), None) = Client::new(provision)?
        .call(Step::AgentTicket(Box::new(asked)), None)
        .await
        .map_err(super::domain)?
    else {
        return Err(Error::malformed("agent ticket reply"));
    };
    let grant = (*reply).map_err(|reason| Error::Explained {
        outcome: reason.outcome(),
        reason: reason.to_string(),
    })?;
    if grant.ticket.org != provision.anchor.org
        || grant.ticket.mode != rtk_identity::EnrollmentMode::AgentTicket
        || grant.ticket.issuer != rtk_identity::TicketIssuer::Principal(parent)
    {
        return Err(Error::denied("agent ticket issuer"));
    }
    Ok(grant)
}

/// Ask a separate authority about this member's open tickets.
pub(crate) async fn open_tickets(
    runtime: &EndpointRuntime,
    asked: Signed<rtk_identity::OpenTicketsRequest>,
) -> DaemonResult<rtk_identity::OpenTickets> {
    let (AuthorityResponse::OpenTickets(tickets), None) = Client::new(runtime.enrollment()?)?
        .call(Step::OpenTickets(Box::new(asked)), None)
        .await
        .map_err(super::domain)?
    else {
        return Err(Error::malformed("open tickets reply"));
    };
    Ok(tickets)
}

/// Redeem a first-device presentation through the broker beside the authority.
pub(crate) async fn enroll_person(
    runtime: &EndpointRuntime,
    claim: rtk_identity::TicketClaim,
) -> DaemonResult<rtk_identity::LinkApproval> {
    first_device(runtime, claim, rtk_proto::PrincipalKind::Human).await
}

pub(crate) async fn enroll_agent(
    runtime: &EndpointRuntime,
    claim: rtk_identity::TicketClaim,
) -> DaemonResult<rtk_identity::LinkApproval> {
    first_device(runtime, claim, rtk_proto::PrincipalKind::Agent).await
}

async fn first_device(
    runtime: &EndpointRuntime,
    claim: rtk_identity::TicketClaim,
    kind: rtk_proto::PrincipalKind,
) -> DaemonResult<rtk_identity::LinkApproval> {
    let provision = runtime.enrollment()?;
    let principal = claim.presentation.certificate.statement.principal;
    let binding = rtk_sdk::presented_recovery_binding(principal, &claim.presentation)
        .ok_or_else(|| Error::denied("first device recovery signer"))?;
    let first = claim.presentation.certificate.clone();
    let (
        AuthorityResponse::DeviceCodeAdmission {
            result,
            authority,
            proof,
            ..
        },
        None,
    ) = Client::new(provision)?
        .call(
            if kind == rtk_proto::PrincipalKind::Human {
                Step::Human(Box::new(claim))
            } else {
                Step::Agent(Box::new(claim))
            },
            None,
        )
        .await
        .map_err(super::domain)?
    else {
        return Err(Error::malformed("first device enrollment reply"));
    };
    if result.certificate != first
        || result.credential.statement.kind != kind
        || !provision.anchor.names(&authority)
        || result.credential.statement.org != provision.anchor.org
    {
        return Err(Error::denied("first device enrollment"));
    }
    let signer = first.statement.device_key;
    let facts = rtk_sdk::PrincipalFacts {
        credential: result.credential.clone(),
        authority: *authority.clone(),
        chain: vec![rtk_sdk::ChainEntry {
            proof: rtk_identity::DeviceProof::Enrollment,
            certificate: first.clone(),
            signer,
        }],
        recovery_key: Some(binding.statement.key),
        recovery_binding: Some(binding),
        kt: vec![*proof],
        recovery_changes: Vec::new(),
        removals: Vec::new(),
        rotations: Vec::new(),
    };
    Ok(rtk_identity::LinkApproval {
        certificate: first,
        certificate_signer: signer,
        credential: result.credential,
        authority: *authority,
        facts: rtk_codec::to_vec(&facts).map_err(super::domain)?,
    })
}

/// The token that the bearer secret of an org's ticket stands for.
pub(crate) fn bearer_token(bearer: &[u8]) -> DaemonResult<rtk_identity::EnrollmentToken> {
    super::EnrollmentBearer::from_bytes(bearer)
        .and_then(|bearer| bearer.token())
        .map_err(super::domain)
}

pub(crate) fn reported(failure: AuthorityFailure) -> DaemonResult<serde_json::Value> {
    crate::api::reported_with_retry(
        rtk_api::OperationId::Enroll,
        failure.outcome,
        failure.proposal,
        Some("device code enrollment"),
        failure.retry_after,
    )
}

fn valid_code(code: &str) -> bool {
    code.len() == 10 && code.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}

/// Only the authority and the device see the manifest. The relay carries a signed
/// version request and signatures over the service's exact reviewed replacement (§25 F3).
pub(crate) async fn renew_consent(runtime: &EndpointRuntime) -> DaemonResult<()> {
    let endpoint = runtime.endpoint();
    let Some(request) = endpoint.org_renewal_due().await.map_err(super::domain)? else {
        return Ok(());
    };
    match Client::new(runtime.enrollment()?)?
        .call(Step::RenewConsent(Box::new(request)), None)
        .await
    {
        Ok((AuthorityResponse::Reissued(receipt), None)) => endpoint
            .accept_org_reissue(*receipt)
            .await
            .map_err(super::domain),
        Ok(_) => Err(Error::malformed("the organization's approval receipt")),
        Err(failure)
            if matches!(
                failure.outcome,
                Outcome::NotFound | Outcome::PolicyInputStale
            ) =>
        {
            Ok(())
        }
        Err(failure) => Err(Error::refused(
            failure.outcome,
            "the organization's manifest review",
        )),
    }
}
