//! PRD §7.11. The authority owns the protocol decisions and journal. This
//! role transports the signed commands and keeps V's rollback counter separate.
use super::{Authority, FileKeyStore, JournalApplier, JournalStore};
use crate::{Error, Result};
use rtk_authority::{
    AnchoredVerifierTransition, CommitAuthorization, CommitReceipt, CommitRequest, CustodianLease,
    EpochBeacon, OperatorCommand, TakeoverCell, VERIFIER_KEY, VerifierConfiguration,
    VerifierDeclaration, VerifierEpoch, VerifierHandoverState, VerifierRedemptionReceipt,
    VerifierTransition,
};
use rtk_crypto::{KeyClass, KeyStore, OsRng, SigningKey};
use rtk_proto::Signed;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierProvisioning {
    pub independence: rtk_kt::IndependenceStatement,
    pub availability_commitment: String,
}

/// A partial installation is distinct from a deployment that never opted in.
pub(super) fn provisioned(directory: &Path) -> Result<bool> {
    match (
        directory.join("keys.rce").try_exists()?,
        directory.join("machine.key").try_exists()?,
    ) {
        (true, true) => Ok(true),
        (false, false) => Ok(false),
        _ => Err(Error::refused(
            rtk_types::Outcome::TargetUnavailable,
            "incomplete verifier store",
        )),
    }
}

/// Offline provisioning. The declaration is public. Only the verifier store
/// holds the signing key. Never replace an existing store's missing key.
pub async fn verifier_declaration(
    state: &Path,
    input: VerifierProvisioning,
) -> Result<Signed<VerifierDeclaration>> {
    if input.availability_commitment.trim().is_empty()
        || rtk_kt::count_independent(std::slice::from_ref(&input.independence), &[]) != 1
    {
        return Err(Error::malformed("verifier declaration"));
    }
    #[cfg(windows)]
    rtk_ipc::ensure_secure_socket_dir(state)?;
    let directory = state.join("authority/verifier");
    crate::custody::pool()?
        .submit(move || -> Result<_> {
            let existing = provisioned(&directory)?;
            let keys = crate::custody::key_store(&directory)?;
            let signer = match keys.signing_key(VERIFIER_KEY).map_err(super::domain)? {
                Some(signer) => signer,
                None if !existing => {
                    let signer = SigningKey::generate(&mut OsRng, KeyClass::Verifier);
                    keys.put_signing_key(VERIFIER_KEY, &signer)
                        .map_err(super::domain)?;
                    signer
                }
                None => return Err(Error::denied("missing verifier signing key")),
            };
            Signed::sign(
                VerifierDeclaration {
                    key: signer.verifying_key(),
                    independence: input.independence,
                    availability_commitment: format!(
                        "{}{}",
                        crate::roles::verifiers::VIEW,
                        input.availability_commitment
                    ),
                },
                &signer,
            )
            .map_err(super::domain)
        })
        .map_err(super::domain)?
        .await
        .map_err(super::domain)?
}

#[derive(Serialize, Deserialize)]
pub enum VerifierRequest {
    Configure(Box<Signed<OperatorCommand<VerifierConfiguration>>>),
    Epoch,
    Advance(Signed<OperatorCommand<VerifierEpoch>>),
    Takeover(Signed<OperatorCommand<TakeoverCell>>),
    Authorize(Signed<CommitRequest>),
    Redeem(Signed<CommitRequest>, Vec<Signed<CommitAuthorization>>),
    RedemptionReceipt(Signed<CommitRequest>),
    RedeemWithReceipts(
        Signed<CommitRequest>,
        Vec<Signed<VerifierRedemptionReceipt>>,
    ),
    Handover(Signed<OperatorCommand<()>>),
    Propose(Box<Signed<OperatorCommand<VerifierTransition>>>),
    Vote(Signed<OperatorCommand<()>>),
    Abort(Box<Signed<OperatorCommand<VerifierTransition>>>),
    Begin(
        Box<Signed<OperatorCommand<VerifierTransition>>>,
        Vec<Signed<VerifierTransition>>,
    ),
    Anchored(Box<Signed<OperatorCommand<rtk_kt::WitnessedJournalHead>>>),
    Import {
        command: Box<Signed<OperatorCommand<VerifierConfiguration>>>,
        evidence: Box<AnchoredVerifierTransition>,
        handover: Box<VerifierHandoverState>,
    },
    Accept(Box<AnchoredVerifierTransition>),
    Adopt(
        Box<AnchoredVerifierTransition>,
        Vec<Signed<VerifierTransition>>,
    ),
    Equivocation(
        Box<AnchoredVerifierTransition>,
        Box<AnchoredVerifierTransition>,
    ),
}

#[derive(Serialize, Deserialize)]
pub enum VerifierResponse {
    Epoch(Signed<EpochBeacon>),
    Lease(Signed<CustodianLease>),
    Authorization(Signed<CommitAuthorization>),
    Receipt(Signed<CommitReceipt>),
    RedemptionReceipt(Signed<VerifierRedemptionReceipt>),
    Handover(VerifierHandoverState),
    Vote(Box<Signed<VerifierTransition>>),
    Head(rtk_store::JournalHead),
    Anchored(Box<AnchoredVerifierTransition>),
    Done,
}

pub(super) async fn dispatch<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    request: VerifierRequest,
) -> rtk_authority::Result<VerifierResponse> {
    use VerifierRequest as Q;
    use VerifierResponse as A;
    if service.is_fail_closed() {
        return Err(rtk_authority::Error::Refused(
            rtk_types::Outcome::JournalUnavailable,
        ));
    }
    Ok(match request {
        Q::Configure(cmd) => A::Epoch(service.configure_verifier(*cmd).await?),
        Q::Epoch => A::Epoch(service.verifier_epoch().await?),
        Q::Advance(cmd) => A::Epoch(service.advance_verifier_epoch(cmd).await?),
        Q::Takeover(cmd) => A::Lease(service.takeover_cell(cmd).await?),
        Q::Authorize(req) => A::Authorization(service.authorize_commit(req).await?),
        Q::Redeem(req, quorum) => A::Receipt(service.redeem_commit(req, quorum).await?),
        Q::RedemptionReceipt(req) => A::RedemptionReceipt(service.redemption_receipt(req).await?),
        Q::RedeemWithReceipts(req, receipts) => {
            A::Receipt(service.redeem_commit_with_receipts(req, receipts).await?)
        }
        Q::Handover(query) => A::Handover(service.verifier_handover_state(query).await?),
        Q::Propose(cmd) => A::Vote(Box::new(service.propose_verifier_transition(*cmd).await?)),
        Q::Vote(query) => A::Vote(Box::new(service.verifier_transition_vote(query).await?)),
        Q::Abort(cmd) => {
            service.abort_verifier_transition(*cmd).await?;
            A::Done
        }
        Q::Begin(cmd, approvals) => {
            A::Head(service.begin_verifier_transition(*cmd, approvals).await?)
        }
        Q::Anchored(query) => A::Anchored(Box::new(
            service.anchored_verifier_transition(*query).await?,
        )),
        Q::Import {
            command,
            evidence,
            handover,
        } => {
            service
                .import_verifier_handover(*command, *evidence, *handover)
                .await?;
            A::Done
        }
        Q::Accept(evidence) => A::Vote(Box::new(
            service.accept_verifier_transition(*evidence).await?,
        )),
        Q::Adopt(evidence, acceptances) => A::Epoch(
            service
                .adopt_verifier_transition(*evidence, acceptances)
                .await?,
        ),
        Q::Equivocation(first, second) => {
            service
                .observe_verifier_equivocation(*first, *second)
                .await?;
            A::Done
        }
    })
}
