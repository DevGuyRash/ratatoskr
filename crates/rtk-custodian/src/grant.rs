//! D3/D4 grant-time recording. The controller ceremony is authenticated by the gate's
//! identity layer; the creator's policy, cell passport and grant binding are checked here.
//! rtk-secrets makes the grant decision. No count is spent and no credential is opened.
use crate::protocol::{GrantFacts, UseCall};
use crate::state::{LedgerEvent, LedgerScope, UseLedgerEntry};
use crate::{Custodian, Error, Result};
use rtk_proto::Signed;
use rtk_secrets::policy::{
    ControllerEvidence, ControllerGrant, ControllerGrantKind, PolicyVerification, UsePolicy,
    VerifiedControllerGrant,
};
use rtk_types::{Outcome, SpaceId, Timestamp};

impl GrantFacts {
    /// Verify against the policy that was activated, before attenuation by any relay.
    pub fn verify(&self, policy: &UsePolicy, now: Timestamp) -> Result<VerifiedControllerGrant> {
        let key = match (self.key, self.passkey.as_deref()) {
            (Some(key), None) => rtk_proto::KeyMaterial::Ed25519(key),
            (None, Some(key @ rtk_proto::KeyMaterial::Passkey { .. }))
                if self.separation == rtk_types::ControllerSeparation::Cc2 =>
            {
                key.clone()
            }
            _ => return Err(Outcome::SignatureInvalid.into()),
        };
        if !self.grant.covers(policy) {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(VerifiedControllerGrant::verify(
            &self.grant,
            &ControllerEvidence {
                creator: policy.creator,
                key,
                human: self.human,
                separation: self.separation,
                user_verified: self.user_verified,
                ceremony_completed: self.ceremony_completed,
            },
            now,
        )?)
    }
}

fn grant_entry(
    space: SpaceId,
    policy: &UsePolicy,
    grant: &ControllerGrant,
    reveal: bool,
    now: Timestamp,
) -> Result<UseLedgerEntry> {
    let destination = match &grant.destination {
        rtk_secrets::policy::Destination::Origin { origin, .. } => origin.clone(),
        rtk_secrets::policy::Destination::Executable { digest, .. } => {
            data_encoding::HEXLOWER.encode(digest)
        }
    };
    Ok(UseLedgerEntry {
        receipt: None,
        readers: crate::state::ledger_readers(policy),
        scope: Some(LedgerScope {
            space,
            principal: grant.creator,
            generation: grant.generation,
            grantee: Some(grant.recipient),
            grant_digest: Some(rtk_proto::tagged_digest(
                "ratatoskr.secret.grant-ledger/1",
                grant,
            )?),
        }),
        seq: 0,
        use_class: None,
        handle: grant.handle,
        event: LedgerEvent::Grant,
        use_name: grant.use_name.clone(),
        destination,
        stamp: None,
        at: now,
        outcome: None,
        reveal_equivalent: reveal,
        echo_detected: false,
        attempt: None,
        on_behalf_of: None,
    })
}

fn existing<'a>(
    state: &'a crate::state::State,
    entry: &UseLedgerEntry,
) -> Option<&'a Signed<UseLedgerEntry>> {
    state.ledger.values().rev().find(|signed| {
        signed.statement.event == LedgerEvent::Grant
            && signed.statement.handle == entry.handle
            && signed.statement.scope == entry.scope
    })
}

impl Custodian {
    /// D4. The creator need not hold a recipient envelope. The authenticated
    /// gate supplies the facts from the completed ceremony, once per grant.
    pub(crate) async fn record_activation(
        &self,
        space: SpaceId,
        policy: &UsePolicy,
        grants: &[GrantFacts],
    ) -> Result<()> {
        let now = self.now();
        policy.validate(now)?;
        let mut entries = std::collections::BTreeMap::new();
        for facts in grants {
            let verified = facts.verify(policy, now)?;
            let grant = verified.grant();
            let clause = policy.clause(&grant.use_name)?;
            let Some(kind) = policy.needed_grant(clause) else {
                return Err(Outcome::PolicyDenied.into());
            };
            let reveal = kind == ControllerGrantKind::PassThrough;
            if grant.expires != policy.expires
                || !verified.permits(kind, policy, grant.recipient, clause, now)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let entry = grant_entry(space, policy, grant, reveal, now)?;
            if entries
                .insert((grant.recipient, grant.use_name.clone()), entry)
                .is_some()
            {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        self.transact(|txn, durable| {
            for entry in entries.values() {
                if existing(&durable.state, entry).is_none() {
                    let signed = txn.record(&self.inner.keys, entry.clone())?;
                    txn.put_unposted(signed.statement.seq, policy.creator);
                }
            }
            Ok(())
        })
        .await
    }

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
            self.check_feed(&record, self.now())?;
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
            let signers = record.signers();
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
            let (credential, root) =
                record.credential(call.token.clone(), cell.principal, &call.facts.revoked)?;
            let verified = credential.verify(root, &verification)?;
            if verified.policy() != &record.bundle.policy {
                return Err(Outcome::PolicyDenied.into());
            }
            self.admit_caller(
                &record,
                crate::evidence::Needed::Use,
                cell.principal,
                &call.facts,
                now,
            )?;
            let grant = facts.verify(
                record.bundle.root.as_ref().unwrap_or(&record.bundle.policy),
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
                // An issuance or a top-up is granted inside the confirmation, which says all of it.
                ControllerGrantKind::Issue
                | ControllerGrantKind::TopUp
                | ControllerGrantKind::Reveal => {
                    return Err(Outcome::PolicyDenied.into());
                }
            };
            let entry = grant_entry(
                record.space,
                &record.bundle.policy,
                grant.grant(),
                reveal,
                now,
            )?;
            txn.put_handle(request.handle, record);
            // Deduplicate only after the fresh passport, policy, authority and
            // grant checks. A prior record confers no permission.
            if let Some(previous) = existing(&durable.state, &entry) {
                return Ok(previous.clone());
            }
            txn.record(&self.inner.keys, entry)
        })
        .await
    }
}
