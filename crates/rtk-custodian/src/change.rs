//! A person's yes to one request that changes who may do what at its destination, or sends its data
//! to somebody else (§7.11 ORP (b), AF1 to AF5). The endpoint asks for it and brings it; the
//! custodian checks it itself, as it does for a token it issues, and spends it on one call.

use crate::protocol::AuthorityChange;
use rtk_crypto::VerifyingKey;
use rtk_proto::{Approval, ApprovalScope, CeremonyConfirmation, Signed};
use rtk_types::{Generation, PrincipalId, RequestId, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};

/// The registry operation that confirming one [`SecretChangeAsk`] is.
pub const CHANGE_OP: &str = "secret:change-approval";

/// One request that somebody's tool wants to make with a secret, and that changes who may do what at
/// its destination. It is the whole request, so a yes to it counts for no other one, and for this one
/// once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretChangeAsk {
    pub handle: SecretHandleId,
    pub generation: Generation,
    pub creator: PrincipalId,
    pub requester: PrincipalId,
    /// The agent whose tool asks through `requester`.
    pub on_behalf_of: Option<PrincipalId>,
    pub origin: String,
    pub change: AuthorityChange,
    /// The journaled request that makes it.
    pub request: RequestId,
    pub expires: Timestamp,
}

impl SecretChangeAsk {
    /// What an approval of this names as its request. Not the journaled request's own ID: an approval
    /// that the space wants of every use is given under that one, and is no answer to this.
    pub fn approved_as(&self) -> RequestId {
        let digest = rtk_crypto::sha256(
            &[
                &b"ratatoskr.secret.change-ask/1"[..],
                self.request.as_bytes(),
            ]
            .concat(),
        );
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        RequestId::from_bytes(id)
    }
    pub fn scope(&self) -> ApprovalScope {
        ApprovalScope::Standing {
            selector: format!("one request with secret {} to {}", self.handle, self.origin),
            reach_bound: 1,
            expiry: self.expires,
        }
    }
    /// Whoever's tool asks does not confirm it, unless the credential is their own: then it is the
    /// same person at a device that asks for them.
    pub fn excluded(&self) -> Vec<PrincipalId> {
        (self.requester != self.creator)
            .then_some(self.requester)
            .into_iter()
            .chain(self.on_behalf_of)
            .collect()
    }
}

/// A person's yes to one [`SecretChangeAsk`], with what it takes to check it. Nothing in it is taken
/// on the endpoint's word.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeApproval {
    pub ask: SecretChangeAsk,
    /// The approval the person decided to give.
    pub approval: Approval,
    /// The schema the decision named for the arguments.
    pub schema: String,
    pub confirmation: Signed<CeremonyConfirmation>,
    /// The key of the device that confirmed.
    pub device_key: VerifyingKey,
    /// Whose key it is, where the custodian has to know.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<crate::KeyEvidence>,
}

#[cfg(feature = "adapter-aws")]
mod check {
    use super::{CHANGE_OP, ChangeApproval};
    use crate::{Custodian, Error, Result, protocol::AuthorityChange, state::HandleRecord};
    use rtk_proto::{CeremonyClass, HumanApprovalDecision, UseRequest, args_digest};
    use rtk_types::{Outcome, PrincipalId, Timestamp};
    use serde::Serialize;

    /// The decision a proposal of this class carries, as the endpoint encodes it.
    #[derive(Serialize)]
    enum Decided {
        HumanApproval(HumanApprovalDecision),
    }

    fn same_origin(asked: &str, policy: &str) -> bool {
        let parsed = rtk_net::Origin::parse;
        matches!((parsed(asked), parsed(policy)), (Ok(asked), Ok(policy)) if asked == policy)
    }

    impl ChangeApproval {
        /// The proposal whose confirmation says yes to this.
        fn proposal(&self) -> Result<rtk_types::ProposalId> {
            let decision = rtk_codec::to_vec(&Decided::HumanApproval(HumanApprovalDecision {
                approval: self.approval.clone(),
                schema: self.schema.clone(),
                args: rtk_codec::to_vec(&self.ask)?,
                scope: self.ask.scope(),
            }))?;
            Ok(rtk_policy::proposal_id(&rtk_codec::to_vec(&(
                CeremonyClass::HumanApproval,
                &decision,
            ))?))
        }

        /// Whether it is about exactly `change`, as `request` of `caller` makes it.
        fn is_for(
            &self,
            change: &AuthorityChange,
            record: &HandleRecord,
            caller: PrincipalId,
            request: &UseRequest,
            origin: &str,
        ) -> Result<bool> {
            let (ask, policy, approval) = (&self.ask, &record.bundle.policy, &self.approval);
            let args = rtk_codec::to_vec(ask)?;
            Ok(ask.handle == request.handle
                && ask.handle == policy.handle
                && ask.generation == policy.generation
                && ask.creator == policy.creator
                && ask.requester == caller
                && ask.on_behalf_of == request.on_behalf_of
                && same_origin(&ask.origin, origin)
                && ask.change == *change
                && ask.request == request.request_id
                && approval.space_id == request.space
                && approval.op_id == CHANGE_OP
                && approval.op_digest == rtk_proto::operation_digest(CHANGE_OP, &args)?
                && approval.args_digest == args_digest(&args)?
                && approval.scope_digest == ask.scope().digest()?
                && approval.request_id == ask.approved_as()
                && approval.request_generation == rtk_types::Generation(1)
                && approval.decision == rtk_proto::ApprovalDecision::Approve
                && !ask.excluded().contains(&approval.approver_principal))
        }
    }

    impl Custodian {
        /// The person's decision about this one request (§7.11, §20.1), by the ceremony that issuing a
        /// token takes: confirmed on a device of theirs that no agent reaches, by somebody the
        /// space lets decide.
        #[allow(clippy::too_many_arguments)]
        pub(crate) async fn change_ceremony(
            &self,
            change: &AuthorityChange,
            record: &HandleRecord,
            caller: PrincipalId,
            request: &UseRequest,
            origin: &str,
            yes: Option<&ChangeApproval>,
            now: Timestamp,
        ) -> Result<()> {
            let missing = || Error::from(Outcome::CeremonyRequired);
            let yes = yes.ok_or_else(missing)?;
            let confirmed = yes
                .confirmation
                .verify(&yes.device_key)
                .map_err(|_| Error::from(Outcome::SignatureInvalid))?;
            if !yes.is_for(change, record, caller, request, origin)?
                || confirmed.class != CeremonyClass::HumanApproval
                || confirmed.decision != rtk_proto::CeremonyDecision::Confirm
                || confirmed.proposal != yes.proposal()?
                || confirmed.confirmed_at.is_ahead_of(now)
                || yes.approval.not_before.is_ahead_of(now)
                || now >= yes.approval.expiry
                || now >= yes.ask.expires
            {
                return Err(missing());
            }
            let person = yes.approval.approver_principal;
            self.admit_decider(record, person, now)?;
            let kind = if crate::named::touches(confirmed) {
                self.touching_person(person, confirmed, &yes.device_key, &yes.evidence)
                    .await?
                    .kind
            } else if confirmed.channel != rtk_proto::CeremonyChannel::SeparateDevice {
                return Err(Outcome::SeparationRequired.into());
            } else if self.stands_apart() {
                let evidence = yes
                    .evidence
                    .iter()
                    .find(|evidence| evidence.named.statement.device == confirmed.device);
                let admitted = self.admitted_device(person);
                self.deciding_device(
                    person,
                    confirmed.device,
                    &yes.device_key,
                    evidence,
                    admitted.as_ref(),
                )
                .await?
                .kind
            } else {
                None
            };
            // The administrator admits only a person's device, and the log says of any other whose
            // it is.
            if kind.is_some_and(|kind| kind != rtk_proto::PrincipalKind::Human) {
                return Err(Error::new(
                    Outcome::CeremonyRequired,
                    "a person confirms such a change, and no agent",
                ));
            }
            Ok(())
        }
    }
}
