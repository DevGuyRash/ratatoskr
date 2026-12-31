//! Execute all-member checkpoint compaction through the retention verifier (PRD §8.6).
use crate::store::{kind, seq_key};
use crate::{Endpoint, Result, SdkError};
use rtk_retention::integrity::{SenderChain, SequencedHeader};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Trusted local checkpoint inputs and hash-chain state, without message content or keys.
#[derive(Serialize, Deserialize)]
struct CompactedRange {
    checkpoints: Vec<rtk_proto::Signed<rtk_proto::Checkpoint>>,
    members: BTreeSet<PrincipalId>,
    devices: Vec<(DeviceId, PrincipalId, rtk_crypto::VerifyingKey)>,
    epoch: u64,
    authenticator: [u8; 32],
    chains: BTreeMap<DeviceId, SenderChain>,
}

impl Endpoint {
    /// Compact only an all-member signed range, atomically with its proof. An absent member,
    /// a changed MLS epoch, a mismatching chain or an unverified tombstone leaves all rows intact.
    pub async fn compact_tombstones(
        &self,
        space: SpaceId,
        checkpoints: Vec<rtk_proto::Signed<rtk_proto::Checkpoint>>,
    ) -> Result<usize> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record
                .policy
                .retention_options
                .as_ref()
                .is_some_and(|options| options.compact_tombstones)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let info = crate::space::info(ctx, space)?;
            let roster = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let (epoch, authenticator) = crate::endpoint::with_mls_read(ctx, |p, v| {
                let group = rtk_mls::Group::from_space(space);
                Ok((group.info(p, v)?.epoch, group.epoch_authenticator(p)?))
            })?;
            let authenticator: [u8; 32] = authenticator
                .get(..32)
                .and_then(|b| b.try_into().ok())
                .ok_or(SdkError::Invalid("epoch authenticator"))?;
            let proof = rtk_retention::integrity::covering_checkpoint(
                &checkpoints,
                &info.members,
                &roster,
                space,
                epoch,
                authenticator,
            )?;
            let previous: Option<CompactedRange> = ctx.tx.get("compact-range", space.as_bytes())?;
            let (mut chains, after) = match previous {
                None => (BTreeMap::new(), Seq(0)),
                Some(previous) => {
                    let devices = previous
                        .devices
                        .iter()
                        .map(|(device, principal, key)| {
                            (
                                *device,
                                rtk_retention::integrity::DeviceAuthority {
                                    principal: *principal,
                                    key: *key,
                                },
                            )
                        })
                        .collect();
                    let old = rtk_retention::integrity::covering_checkpoint(
                        &previous.checkpoints,
                        &previous.members,
                        &devices,
                        space,
                        previous.epoch,
                        previous.authenticator,
                    )?;
                    if old.checkpoint().position > proof.checkpoint().position {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    for (sender, chain) in &previous.chains {
                        if chain.space != space
                            || chain.head().sender != *sender
                            || !old.checkpoint().chain_heads.contains(&chain.head())
                        {
                            return Err(Outcome::SignatureInvalid.into());
                        }
                    }
                    (previous.chains, old.checkpoint().position)
                }
            };
            let messages = ctx
                .tx
                .scan::<crate::receive::MessageRecord>(kind::MESSAGE, space.as_bytes())?;
            for (_, held) in &messages {
                if held.annotation.statement.seq <= after
                    || held.annotation.statement.seq > proof.checkpoint().position
                {
                    continue;
                }
                let sender = held.header.statement.sender_device;
                let chain = chains
                    .entry(sender)
                    .or_insert_with(|| SenderChain::new(space, sender));
                chain.append(
                    SequencedHeader {
                        header: &held.header,
                        annotation: &held.annotation,
                    },
                    &roster,
                    &crate::sequencer::key_at(ctx, space, held.annotation.statement.seq)?,
                )?;
            }
            let tombstones = ctx.tx.scan::<rtk_proto::Signed<rtk_proto::Tombstone>>(
                "burn-tombstone",
                space.as_bytes(),
            )?;
            let mut verified = BTreeMap::new();
            for (_, tombstone) in tombstones {
                if tombstone.statement.seq > proof.checkpoint().position {
                    continue;
                }
                let annotation = ctx.tx.get::<rtk_proto::SignedAnnotation>(
                    "burn-annotation",
                    &seq_key(space, tombstone.statement.seq),
                )?;
                let value =
                    crate::facts::verify_tombstone_with(ctx, &tombstone, annotation.as_ref())?
                        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                verified
                    .entry(tombstone.statement.signed_header.statement.sender_device)
                    .or_insert_with(Vec::new)
                    .push(value);
            }
            let mut compacted = Vec::new();
            for (sender, tombstones) in &verified {
                let chain = chains
                    .get(sender)
                    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                compacted.extend(rtk_retention::integrity::compact_tombstones(
                    true, &proof, chain, tombstones,
                )?);
            }
            ctx.tx.put(
                "compact-covering-checkpoint",
                &seq_key(space, proof.checkpoint().position),
                &checkpoints,
            )?;
            let compacted_positions = compacted.iter().map(|t| t.seq).collect();
            for chain in chains.values_mut() {
                chain.prune_tombstones(&proof, &compacted_positions)?;
            }
            ctx.tx.put(
                "compact-range",
                space.as_bytes(),
                &CompactedRange {
                    checkpoints,
                    members: info.members,
                    devices: roster
                        .iter()
                        .map(|(device, authority)| (*device, authority.principal, authority.key))
                        .collect(),
                    epoch,
                    authenticator,
                    chains,
                },
            )?;
            for compact in &compacted {
                let key = seq_key(space, compact.seq);
                ctx.tx.put("compact-tombstone", &key, compact)?;
                ctx.tx.delete("burn-tombstone", &key)?;
                ctx.tx.delete("burn-annotation", &key)?;
                ctx.tx.delete("native-burn-notice", &key)?;
                // The retained feed/journal proof and compact range supply history. The
                // compact record retains no body, signed header or full burn authorization.
                crate::request_close::compact(ctx.tx, &key)?;
                ctx.tx.delete(kind::MESSAGE, &key)?;
            }
            Ok(compacted.len())
        })
        .await
    }
}
