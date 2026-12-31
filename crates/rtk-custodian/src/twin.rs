//! Twin-gated MRA-2 reads (§7.11, Appendix G "ordinary reads", "review miss").
//!
//! The custodian executes a safe, idempotent read under the primary and its twin concurrently,
//! in random order, over independent connections, with no metadata saying which carries the
//! primary, and compares the projections field by field (`rtk_secrets::twin::TwinGate`).
//! Before either request it reserves the worst declared identifier capacity and the one-bit
//! mismatch alarm against both lineages. A field reaches the agent only when it matched byte for
//! byte (or conforms to a declared identifier scheme). An answer to only one of the two that the
//! adapter refuses is a mismatch too. A mismatch re-issues the pair once; a
//! persistent mismatch quarantines the operation for this secret (it falls to MRA-3), charges
//! one bit to each lineage, records `orp-reflection-suspected`, raises adapter review and tells
//! the creator to rotate at the source.
use crate::adapter::{FieldRuleSpec, FieldType, IdentifierSpec, OperationManifest, ParamMap};
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::scrub::Scrubber;
use crate::state::HandleRecord;
use crate::usepath::{Check, Prepared, Received, Release};
use crate::value::SecretValue;
use rtk_proto::UseRequest;
use rtk_secrets::ledger::Charge;
use rtk_secrets::machine::AdmittedUse;
use rtk_secrets::policy::Parameter;
use rtk_secrets::twin::{
    CollisionBound, FieldRule, IdentifierScheme, ProjectionSchema, TwinCharge, TwinDecision,
    TwinGate, TwinMetadata,
};
use rtk_types::{PrincipalId, Timestamp};
use std::collections::BTreeMap;

/// The twin-gating schema an operation's generated projection declares.
pub(crate) fn projection_schema(op: &OperationManifest) -> Result<ProjectionSchema> {
    let mut fields = BTreeMap::new();
    for field in op.projection {
        let rule = match field.rule {
            FieldRuleSpec::Compared { near_uniform_bits } if near_uniform_bits > 0 => {
                FieldRule::Compared {
                    bound: CollisionBound::NearUniform {
                        bits: near_uniform_bits,
                    },
                }
            }
            // Without reviewed collision evidence only the trivial bound is justified.
            FieldRuleSpec::Compared { .. } => FieldRule::Compared {
                bound: CollisionBound::Probability {
                    numerator: 1,
                    denominator: 1,
                },
            },
            FieldRuleSpec::Volatile => FieldRule::Volatile,
            FieldRuleSpec::TwinVariant => FieldRule::TwinVariant,
            FieldRuleSpec::SecretDerived => FieldRule::SecretDerived,
            FieldRuleSpec::Identifier {
                scheme,
                capacity_bits,
            } => FieldRule::Identifier {
                scheme: match (scheme, field.ty) {
                    (IdentifierSpec::UuidV4, _) => IdentifierScheme::UuidV4,
                    (IdentifierSpec::Recomputed { .. }, _) => IdentifierScheme::Recomputed,
                    (IdentifierSpec::MonotonicInteger, FieldType::Integer { max, .. }) => {
                        IdentifierScheme::MonotonicInteger {
                            maximum: u64::try_from(max).unwrap_or(0),
                        }
                    }
                    (IdentifierSpec::Timestamp, FieldType::Integer { min, max }) => {
                        IdentifierScheme::Timestamp {
                            minimum: u64::try_from(min).unwrap_or(0),
                            maximum: u64::try_from(max).unwrap_or(0),
                        }
                    }
                    (IdentifierSpec::Enumeration, FieldType::Enum(values)) => {
                        IdentifierScheme::Enumeration(
                            values
                                .iter()
                                .map(|value| value.as_bytes().to_vec())
                                .collect(),
                        )
                    }
                    // `build.rs` refuses every other pair. Nothing conforms to an empty set.
                    _ => IdentifierScheme::Enumeration(Default::default()),
                },
                capacity: Charge::bits(capacity_bits)?,
            },
        };
        fields.insert(field.name.to_owned(), rule);
    }
    Ok(ProjectionSchema {
        fields,
        max_field_bytes: 64 * 1024,
    })
}

/// What each identifier that repeats a part of the request has to be, from the request itself.
fn recomputed(op: &OperationManifest, params: &ParamMap) -> BTreeMap<String, Vec<u8>> {
    op.projection
        .iter()
        .filter_map(|field| {
            let FieldRuleSpec::Identifier {
                scheme: IdentifierSpec::Recomputed { from },
                ..
            } = field.rule
            else {
                return None;
            };
            let value = match params.get(from)? {
                Parameter::Text(text) => text.clone(),
                Parameter::Integer(number) => number.to_string(),
                Parameter::Boolean(flag) => flag.to_string(),
            };
            Some((field.name.to_owned(), value.into_bytes()))
        })
        .collect()
}

/// Arm twin gating for a primary's MRA-2 operation (refused with `twin-not-distinct` or
/// `twin-not-independent`; the use then falls to MRA-3 and no twin bound is claimed).
pub(crate) fn arm(
    primary: &HandleRecord,
    twin: &HandleRecord,
    owner: PrincipalId,
    same_issuer_scope: bool,
    adapter: &str,
    op: &OperationManifest,
) -> Result<TwinGate> {
    let independent = |r: &HandleRecord| {
        matches!(
            r.origin,
            rtk_proto::IngestOrigin::Generate | rtk_proto::IngestOrigin::Exchange
        )
    };
    Ok(TwinGate::arm(
        TwinMetadata {
            primary: primary.lineage,
            twin: twin.lineage,
            twin_version: twin.version,
            same_principal: primary.bundle.policy.creator == twin.bundle.policy.creator,
            same_issuer_scope,
            distinct_fingerprints: primary.lineage != twin.lineage,
            independent_minting: independent(primary) && independent(twin),
        },
        adapter.to_owned(),
        op.name.to_owned(),
        owner,
        projection_schema(op)?,
    )?)
}

fn as_projection(fields: &BTreeMap<String, Vec<u8>>) -> rtk_secrets::twin::Projection<'_> {
    rtk_secrets::twin::Projection {
        fields: fields
            .iter()
            .map(|(k, v)| (k.clone(), v.as_slice()))
            .collect(),
    }
}

impl Custodian {
    pub(crate) fn check_pair_release(
        &self,
        txn: &crate::commit::Txn<'_>,
        primary: &HandleRecord,
    ) -> Result<()> {
        let twin = primary
            .twin
            .and_then(|id| txn.handle(&id))
            .ok_or_else(|| Error::denied("missing companion"))?;
        self.check_pair(txn, primary, twin, self.now())
    }

    /// Fence a prepared comparison to the policies and actual lineages that
    /// were admitted. Repeat at both sends and while committing each result.
    fn check_pair(
        &self,
        txn: &crate::commit::Txn<'_>,
        primary: &HandleRecord,
        twin: &HandleRecord,
        as_of: Timestamp,
    ) -> Result<()> {
        let now = self.now();
        crate::pair::validate(&primary.bundle.policy, &twin.bundle.policy)?;
        let binding = primary
            .bundle
            .pair
            .as_ref()
            .ok_or(rtk_types::Outcome::TwinNotIndependent)?;
        if primary.bundle.pair != twin.bundle.pair || binding.proof.statement.expires <= now {
            return Err(Error::denied("expired or superseded pair"));
        }
        for expected in [primary, twin] {
            let current = txn
                .handle(&expected.bundle.policy.handle)
                .ok_or_else(|| Error::denied("missing pair member"))?;
            if current.version != expected.version
                || current.lineage != expected.lineage
                || current.bundle.pair != expected.bundle.pair
                || current.envelope.is_none()
                || current.revoked
            {
                return Err(Error::denied("pair changed"));
            }
            self.check_feed(current, now)?;
            current.state.live(&current.bundle.policy, now, as_of)?;
            txn.registry().usable(current.version, now)?;
        }
        Ok(())
    }

    pub(crate) async fn settle_pending_twins(&self) -> Result<()> {
        self.transact(|txn, _| {
            for id in txn.handle_ids() {
                if let Some(mut gate) = txn.twin(&id).cloned() {
                    let (_, ledgers) = txn.releases_and_ledgers();
                    if gate.recover_pending(ledgers)? {
                        txn.put_twin(id, gate);
                    }
                }
            }
            Ok(())
        })
        .await
    }
    /// One twin-gated read (§7.11). Releases only matched fields, or `sealed` after a persistent
    /// mismatch, and retains either credential's echoes for the signed use even on refusal.
    pub(crate) async fn twin_read(
        &self,
        record: &HandleRecord,
        request: &UseRequest,
        prepared: &Prepared,
        admitted: &AdmittedUse,
        value: SecretValue,
    ) -> Result<Release> {
        // Keep a recipient-key rotation out until both comparisons have settled.
        let _active = crate::settle::InFlight::hold(&self.inner, self.random())
            .map_err(|_| Error::from(rtk_types::Outcome::Overloaded))?;
        let primary_id = request.handle;
        let twin_id = record.twin.ok_or_else(|| Error::denied("no twin"))?;
        let twin = self
            .read(|state, _| {
                state
                    .handles
                    .get(&twin_id)
                    .cloned()
                    .ok_or_else(|| Error::denied("twin missing"))
            })
            .await?;
        let charge = TwinCharge {
            release: admitted.release(),
            primary_slice: record.leak_slice,
            twin_slice: twin.leak_slice,
            custodian: self.inner.keys.ledger_owner(),
        };
        self.transact(|txn, _| {
            self.check_pair(txn, record, &twin, prepared.revocation_as_of)?;
            let mut gate = txn
                .twin(&primary_id)
                .cloned()
                .ok_or_else(|| Error::denied("twin gate not armed"))?;
            let (_, ledgers) = txn.releases_and_ledgers();
            gate.prepare(&charge, ledgers)?;
            txn.put_twin(primary_id, gate);
            Ok(())
        })
        .await?;
        let mut echo = false;
        let recomputed = prepared
            .operation
            .map(|operation| recomputed(operation, &prepared.params))
            .unwrap_or_default();
        let result = async {
            rtk_env::failpoint!("custodian.twin.after_prepare")?;
            let twin_value = self
                .open_envelope(
                    twin.envelope
                        .clone()
                        .ok_or_else(|| Error::denied("twin burned"))?,
                    twin.bundle.policy.clone(),
                )
                .await?;
            let adapter = prepared
                .adapter
                .clone()
                .ok_or_else(|| Error::denied("adapter absent"))?;
            for _ in 0..2 {
                self.read(|state, _| {
                    self.check_pair(
                        &crate::commit::Txn::new(state),
                        record,
                        &twin,
                        prepared.revocation_as_of,
                    )
                })
                .await?;
                // Random order, independent connections, no role metadata.
                let primary_first = self.random::<1>()[0] & 1 == 0;
                let primary_received = Received::for_release(
                    Check::Scrub,
                    &value,
                    record.bundle.policy.evidence.kind,
                    prepared.plan.as_ref(),
                )?;
                let twin_received = Received::for_release(
                    Check::Scrub,
                    &twin_value,
                    twin.bundle.policy.evidence.kind,
                    prepared.plan.as_ref(),
                )?;
                let run_primary = self.execute(
                    adapter.as_ref(),
                    prepared,
                    request,
                    record,
                    &value,
                    &primary_received,
                );
                let run_twin = self.execute(
                    adapter.as_ref(),
                    prepared,
                    request,
                    &twin,
                    &twin_value,
                    &twin_received,
                );
                let (primary, twin_projection) = if primary_first {
                    tokio::join!(biased; run_primary, run_twin)
                } else {
                    let (t, p) = tokio::join!(biased; run_twin, run_primary);
                    (p, t)
                };
                // Both requests finished, including any rejected reply. Preserve their scans
                // before propagating either refusal, and across a comparison's reissue.
                echo |= primary_received.echo() || twin_received.echo();
                // No comparison without two answers. A connection that ends before an answer may be
                // an ordinary failure, and nothing here tells whether the destination chose it.
                let unanswered = |received: &Received, side: &Result<_>| {
                    side.as_ref()
                        .err()
                        .filter(|_| !received.answered())
                        .cloned()
                };
                if let Some(error) = unanswered(&primary_received, &primary)
                    .or_else(|| unanswered(&twin_received, &twin_projection))
                {
                    return Err(error);
                }
                let both = match (primary, twin_projection) {
                    (Ok(primary), Ok(twin)) => Some((primary, twin)),
                    (Err(_), Err(_)) => return Err(crate::adapter::schema::fixed_error()),
                    _ => None,
                };
                let fields = both
                    .as_ref()
                    .map(|(primary, twin)| (primary.canonical_fields(), twin.canonical_fields()));
                let decision = self
                    .transact(|txn, _| {
                        self.check_pair(txn, record, &twin, prepared.revocation_as_of)?;
                        let mut gate = txn
                            .twin(&primary_id)
                            .cloned()
                            .ok_or_else(|| Error::denied("twin gate not armed"))?;
                        let mut reflection = txn.reflection().clone();
                        let (_, ledgers) = txn.releases_and_ledgers();
                        let decision = match &fields {
                            Some((primary, twin)) => gate.compare(
                                &as_projection(primary),
                                &as_projection(twin),
                                &recomputed,
                                &charge,
                                ledgers,
                                &mut reflection,
                            )?,
                            None => gate.one_refused(&charge, ledgers, &mut reflection)?,
                        };
                        txn.put_twin(primary_id, gate);
                        *txn.reflection_mut() = reflection;
                        if matches!(decision, TwinDecision::Quarantined { .. })
                            && let Some(r) = txn.handle_mut(&primary_id)
                        {
                            // Tell the creator to rotate at the source.
                            r.state.record_echo();
                        }
                        Ok(decision)
                    })
                    .await?;
                match decision {
                    TwinDecision::Release { fields, .. } => {
                        let (primary, _) = both.ok_or_else(|| Error::denied("no twin answer"))?;
                        let output = primary.release(|name| fields.contains(name));
                        let scrubber =
                            Scrubber::for_kind(value.expose(), record.bundle.policy.evidence.kind);
                        let (output, found) =
                            scrubber.scrub(&output, request.handle.to_string().as_bytes());
                        echo |= found;
                        let other = Scrubber::for_kind(
                            twin_value.expose(),
                            twin.bundle.policy.evidence.kind,
                        );
                        let (output, found) =
                            other.scrub(&output, request.handle.to_string().as_bytes());
                        echo |= found;
                        return Ok(output);
                    }
                    TwinDecision::Reissue => continue,
                    TwinDecision::Quarantined { .. } => break,
                }
            }
            // A persistent mismatch: the agent receives `sealed`; the gate charged one bit to each
            // lineage, dropped the field for this secret and recorded `orp-reflection-suspected`.
            tracing::warn!(
                adapter = adapter.manifest().id,
                "twin mismatch persisted: orp-reflection-suspected"
            );
            Ok(crate::protocol::SEALED.to_vec())
        }
        .await;
        if result.is_err() {
            // No output escaped: resolve pre-send, comparison, and execution failures alike.
            self.transact(|txn, _| {
                let mut gate = txn
                    .twin(&primary_id)
                    .cloned()
                    .ok_or_else(|| Error::denied("twin gate missing"))?;
                let (_, ledgers) = txn.releases_and_ledgers();
                gate.abort_unobserved(ledgers)?;
                txn.put_twin(primary_id, gate);
                Ok(())
            })
            .await?;
        }
        Ok(match result {
            Ok(output) => Release::Ready(output, echo),
            Err(error) => Release::Ready(Vec::new(), echo).refused(error),
        })
    }
}
