//! D3/D4 grant-time recording. The controller ceremony is authenticated by the gate's
//! identity layer; the creator's policy, cell passport and grant binding are checked here.
//! rtk-secrets makes the grant decision. No count is spent and no credential is opened.
use crate::protocol::UseCall;
use crate::state::{LedgerEvent, UseLedgerEntry};
use crate::{Custodian, Error, Result};
use rtk_proto::Signed;
use rtk_secrets::policy::{
    ControllerEvidence, ControllerGrantKind, PolicyCredential, PolicyVerification,
    VerifiedControllerGrant,
};
use rtk_types::Outcome;
use std::collections::BTreeMap;

impl Custodian {
    pub async fn record_controller_grant(&self, call: UseCall) -> Result<Signed<UseLedgerEntry>> {
        let now = self.now();
        let request = &call.passport.statement;
        let facts = call
            .facts
            .grant
            .as_ref()
            .ok_or_else(|| Error::from(Outcome::CeremonyRequired))?;
        self.transact(|txn, durable| {
            let mut record = txn
                .handle(&request.handle)
                .cloned()
                .ok_or_else(|| Error::from(Outcome::NotFound))?;
            let cell = durable
                .state
                .cells
                .values()
                .find(|c| c.key == request.cell_key && !c.destroyed && now < c.valid_until)
                .ok_or_else(|| Error::denied("grant passport cell"))?;
            let attestation = rtk_secrets::passport::CellAttestation {
                caller: cell.principal,
                key: cell.key,
                attestation_digest: rtk_crypto::sha256(&cell.attestation),
                valid_until: cell.valid_until,
                verified: true,
            };
            txn.passports_mut().redeem(
                &call.passport,
                &attestation,
                cell.principal,
                request.request_id,
                now,
            )?;
            let signers: BTreeMap<_, _> = record
                .relay_signers
                .iter()
                .map(|(k, v)| (rtk_secrets::CustodianId::from(*k), *v))
                .collect();
            let verification = PolicyVerification {
                caller_is_agent: call.facts.caller_is_agent,
                relay_signers: &signers,
                now,
                caller: cell.principal,
                holder: request.cell_key.to_bytes(),
                space: request.space,
                relay: false,
                revoked: &call.facts.revoked,
                revocation_as_of: call.facts.revocation_as_of,
            };
            let token = rtk_policy::CapabilityToken::from_bytes(call.token.clone())?;
            let credential = match &record.bundle.root {
                Some(root) => {
                    PolicyCredential::from_relay(root.clone(), record.bundle.relays.clone(), token)?
                }
                None => PolicyCredential::from_parts(record.bundle.policy.clone(), token),
            };
            let verified = credential.verify(record.creator_root, &verification)?;
            if verified.policy() != &record.bundle.policy
                || !call.facts.authority_allowed
                || !call.facts.approvals_satisfied
                || !call.facts.andon_clear
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let grant = VerifiedControllerGrant::verify(
                &facts.grant,
                &ControllerEvidence {
                    creator: record.bundle.policy.creator,
                    key: facts.key,
                    human: facts.human,
                    separation: facts.separation,
                    user_verified: facts.user_verified,
                    ceremony_completed: facts.ceremony_completed,
                },
                now,
            )?;
            if grant.grant().use_name != request.use_name
                || grant.grant().recipient != cell.principal
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let reveal = match grant.grant().kind {
                ControllerGrantKind::PassThrough => {
                    record
                        .state
                        .record_pass_through_grant(&verified, &grant, now)?;
                    true
                }
                ControllerGrantKind::HighValueWrite => {
                    record
                        .state
                        .record_high_value_write_grant(&verified, &grant, now)?;
                    false
                }
                ControllerGrantKind::Reveal => return Err(Outcome::PolicyDenied.into()),
            };
            let destination = match &grant.grant().destination {
                rtk_secrets::policy::Destination::Origin { origin, .. } => origin.clone(),
                rtk_secrets::policy::Destination::Executable { digest, .. } => {
                    data_encoding::HEXLOWER.encode(digest)
                }
            };
            txn.put_handle(request.handle, record);
            txn.record(
                &self.inner.keys,
                UseLedgerEntry {
                    seq: 0,
                    use_class: None,
                    handle: request.handle,
                    event: LedgerEvent::Grant,
                    use_name: request.use_name.clone(),
                    destination,
                    stamp: None,
                    at: now,
                    outcome: None,
                    reveal_equivalent: reveal,
                    echo_detected: false,
                    attempt: None,
                },
            )
        })
        .await
    }
}
