//! PRD §7.11 MRA-2, §25 D3. The issuer-facing custodian signs what it
//! minted and compared. A carrier cannot replace either envelope, invent
//! issuer evidence, or turn the second credential into a separate grant.
use crate::{Custodian, Error, PolicyBundle, Result, ingest::version_id, protocol::AcceptFacts};
use rtk_proto::{IngestOrigin, SecretPayload, Signed};
use rtk_secrets::policy::{UseClause, UsePolicy};
use rtk_types::{EffectClass, MraClass, Outcome, SecretHandleId, Timestamp, UseClass};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairProof {
    pub source: rtk_crypto::X25519Public,
    pub issuer: String,
    pub primary: SecretHandleId,
    pub second: SecretHandleId,
    pub primary_digest: [u8; 32],
    pub companion_digest: [u8; 32],
    pub same_scope: bool,
    pub expires: Timestamp,
}
impl rtk_proto::Statement for PairProof {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.secret.twin-issuance/1",
            rtk_crypto::KeyClass::Device,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    pub proof: Signed<PairProof>,
    // Present only in transit. Each held envelope follows its own key rotation,
    // revocation and destruction. The anchored records keep the signed binding.
    pub companion: Option<SecretPayload>,
}

pub(crate) fn clause(policy: &UsePolicy) -> Result<Option<&UseClause>> {
    let mut clauses = policy
        .uses
        .iter()
        .filter(|c| c.twin.is_some() || c.class == UseClass::Mediated(MraClass::Mra2));
    let Some(first) = clauses.next() else {
        return Ok(None);
    };
    if clauses.next().is_some()
        || first.class != UseClass::Mediated(MraClass::Mra2)
        || first.effect != EffectClass::E1
        || first.twin.is_none()
        || policy.relay.is_some()
    {
        return Err(Outcome::CapabilityAbsent.into());
    }
    Ok(Some(first))
}

pub(crate) fn validate(p: &UsePolicy, t: &UsePolicy) -> Result<()> {
    let a = clause(p)?.ok_or(Outcome::TwinNotIndependent)?;
    let b = clause(t)?.ok_or(Outcome::TwinNotIndependent)?;
    if p.handle == t.handle || p.lineage == t.lineage {
        return Err(Outcome::TwinNotDistinct.into());
    }
    if a.twin != Some(version_id(t.handle, t.generation))
        || b.twin != Some(version_id(p.handle, p.generation))
        || p.creator != t.creator
        || p.recipients != t.recipients
        || p.generation != t.generation
        || p.evidence != t.evidence
        || p.high_value != t.high_value
        || p.require_attested != t.require_attested
        || t.uses.len() != 1
        || t.reveal != rtk_secrets::policy::Reveal::Never
        || a.charged
        || b.charged
        || p.require_charged
        || t.require_charged
        || a.form != b.form
        || a.destination != b.destination
        || a.parameters != b.parameters
    {
        return Err(Outcome::TwinNotIndependent.into());
    }
    Ok(())
}

fn digest(policy: &UsePolicy, payload: &SecretPayload) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.secret.paired-envelopes/1",
        &(policy.digest()?, &payload.envelopes),
    )?)
}

impl Custodian {
    pub(crate) fn bind_pair(
        &self,
        primary: &mut SecretPayload,
        other: &SecretPayload,
        issuer: &str,
        expires: Timestamp,
    ) -> Result<()> {
        let mut bundle = PolicyBundle::decode(&primary.policy)?;
        let twin = PolicyBundle::decode(&other.policy)?;
        validate(&bundle.policy, &twin.policy)?;
        let proof = Signed::sign(
            PairProof {
                source: self.inner.keys.custodian_key(),
                issuer: issuer.to_owned(),
                primary: bundle.policy.handle,
                second: twin.policy.handle,
                primary_digest: digest(&bundle.policy, primary)?,
                companion_digest: digest(&twin.policy, other)?,
                same_scope: true,
                expires: expires.min(bundle.policy.expires).min(twin.policy.expires),
            },
            self.inner.keys.device(),
        )?;
        bundle.pair = Some(Box::new(Delivery {
            proof,
            companion: Some(other.clone()),
        }));
        primary.policy = bundle.encode()?;
        Ok(())
    }

    pub(crate) fn verify_pair(
        &self,
        primary: &SecretPayload,
        bundle: &PolicyBundle,
        facts: &AcceptFacts,
    ) -> Result<()> {
        let delivery = bundle.pair.as_ref().ok_or(Outcome::TwinNotIndependent)?;
        let other = delivery
            .companion
            .as_ref()
            .ok_or(Outcome::TwinNotIndependent)?;
        let source = delivery.proof.statement.source;
        let key = if self.inner.keys.custodian_key() == source
            || self.inner.keys.earlier_keys().contains(&source)
        {
            self.inner.keys.statement_key()
        } else {
            facts
                .relay_signers
                .iter()
                .find(|(k, _)| *k == source)
                .map(|(_, k)| *k)
                .ok_or(Outcome::SignatureInvalid)?
        };
        let proof = delivery
            .proof
            .verify(&key)
            .map_err(|_| Error::from(Outcome::SignatureInvalid))?;
        let twin = PolicyBundle::decode(&other.policy)?;
        validate(&bundle.policy, &twin.policy)?;
        if facts.origin != IngestOrigin::Exchange
            || !proof.same_scope
            || proof.expires <= self.now()
            || proof.primary != bundle.policy.handle
            || proof.second != twin.policy.handle
            || proof.primary_digest != digest(&bundle.policy, primary)?
            || proof.companion_digest != digest(&twin.policy, other)?
            || twin.pair.is_some()
            || twin.root.is_some()
            || bundle.root.is_some()
            || other.authority.is_some()
        {
            return Err(Outcome::TwinNotIndependent.into());
        }
        Ok(())
    }
}
