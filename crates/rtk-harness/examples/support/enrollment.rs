//! §4.2 and §20.1. A real short code and its separate-device approval, scoped to this request.
use super::fixture::{Fixture, requester};
use rtk_authority::{CodeSelection, DeviceCodeDecision};
use rtk_crypto::{KeyClass, SigningKey};
use rtk_env::Clock;
use rtk_harness::Error;
use rtk_identity::EnrollmentProof;
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, PrincipalKind, Signed, rendered_digest,
};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome};
use std::sync::Arc;

pub(super) async fn run(digest: [u8; 32]) -> Result<(), Error> {
    let mut f = Fixture::new();
    let authority = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory()?),
            Arc::new(SqliteJournalStore::in_memory()?),
        )
        .await;
    let (human, key) = f.enroll(&authority, 2, PrincipalKind::Human).await;
    let plan = f.plan(3, PrincipalKind::Agent);
    let agent = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let device = DeviceId::from_bytes(digest[..16].try_into().map_err(|_| Error::Malformed)?);
    let approver = human.certificate.statement.device;
    let convert = |error: rtk_authority::Error| Error::Refused(error.outcome());
    let code = authority
        .begin_device_code(
            requester(human.credential.statement.principal_id),
            plan.principal,
            &mut f.rng,
        )
        .await
        .map_err(convert)?;
    let ticket = code.ticket.id;
    let proof = EnrollmentProof::sign(&code.ticket, &code.token, device, &agent)?;
    authority
        .prove_device_code(ticket, code.token, proof)
        .await
        .map_err(convert)?;
    let selection = Signed::sign(
        CodeSelection {
            code_digest: rtk_crypto::sha256(code.user_code.as_bytes()),
            plan: plan.clone(),
            approver,
            expiry: f.clock.now().saturating_add(DurationMs::from_mins(1)),
        },
        &key,
    )?;
    let proposal = authority
        .device_code_proposal(selection)
        .await
        .map_err(convert)?;
    let decision: DeviceCodeDecision = rtk_codec::from_slice(&proposal.decision)?;
    let rendered = rendered_digest(&proposal, &decision.render().map_err(convert)?)?;
    let certificate = Signed::sign(decision.certificate, &key)?;
    for channel in [
        CeremonyChannel::SharedShell,
        CeremonyChannel::SeparateDevice,
    ] {
        let confirmation = Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered,
                channel: channel.clone(),
                device: approver,
                confirmed_at: f.clock.now(),
            },
            &key,
        )?;
        let result = authority
            .approve_device_code(ticket, Some(confirmation), Some(certificate.clone()))
            .await;
        if channel == CeremonyChannel::SharedShell {
            if !result.is_err_and(|e| e.outcome() == Outcome::CeremonyRequired) {
                return Err(Error::Malformed);
            }
        } else {
            let enrolled = result.map_err(convert)?;
            let confirmed = enrolled.certificate.verify(&key.verifying_key())?;
            if confirmed.device != device
                || confirmed.device_key != agent.verifying_key()
                || enrolled.credential.statement.principal_id != plan.principal
                || enrolled.credential.statement.controller_set != plan.controllers
            {
                return Err(Error::Malformed);
            }
        }
    }
    Ok(())
}
