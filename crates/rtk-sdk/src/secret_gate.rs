//! Value-free identity and authority facts for the daemon's §7.11 custodian driver.
use crate::{Endpoint, Result, SdkError};
use rtk_broker::endpoint_feeds::FeedCursor;
use rtk_crypto::VerifyingKey;
use rtk_types::{DeviceId, Outcome, SpaceId, Timestamp};

pub struct SecretGateState {
    pub caller_is_agent: bool,
    pub revoked: Vec<Vec<u8>>,
    pub revocation_as_of: Timestamp,
    /// The caller holds the right in the space's current policy.
    pub authority_allowed: bool,
    /// No andon pauses dispatch or stops execution for the caller in the space (§14.5).
    pub andon_clear: bool,
    /// No core operation the right authorizes needs a named approval (§6.9). The gate holds no
    /// approvals, so an operation whose registry entry needs one is never satisfied here.
    pub approvals_satisfied: bool,
}
impl SecretGateState {
    /// Refuse unless every gate fact holds, where a surface decides before asking the custodian.
    pub fn require(&self) -> Result<()> {
        if self.authority_allowed && self.andon_clear && self.approvals_satisfied {
            Ok(())
        } else {
            Err(Outcome::PolicyDenied.into())
        }
    }
}

/// Whether every core operation that `right` authorizes runs without a named approval.
fn approvals_satisfied(right: &str) -> bool {
    let Ok(right) = rtk_policy::Right::new(right) else {
        return false;
    };
    rtk_policy::OperationRegistry::core()
        .descriptors()
        .all(|operation| {
            !operation.required_rights.contains(&right) || !operation.approval_required
        })
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct RevocationIntent {
    request: rtk_broker::wire::RevokeSubmit,
    position: Option<u64>,
}

impl crate::BrokerClient {
    /// Commit through the broker's existing owner-policy revocation service before marking
    /// local state. The durable request ID and timestamp survive a lost reply; a refusal never
    /// becomes a local-only revocation advertised as an authority-journal commit.
    pub async fn revoke_secret(
        &self,
        space: SpaceId,
        handle: rtk_types::SecretHandleId,
    ) -> Result<u64> {
        self.endpoint
            .secret_gate_state(space, "secret:create".into())
            .await?
            .require()?;
        let key = [space.as_bytes().as_slice(), handle.as_bytes().as_slice()].concat();
        let storage_key = key.clone();
        let mut intent = self
            .endpoint
            .run(move |ctx| {
                if let Some(intent) = ctx
                    .tx
                    .get::<RevocationIntent>("native-secret-revoke-intent", &storage_key)?
                {
                    return Ok(intent);
                }
                let intent = RevocationIntent {
                    request: rtk_broker::wire::RevokeSubmit {
                        id: rtk_proto::RevocationId::from_bytes(ctx.random()),
                        target: rtk_proto::RevocationTarget::Secret { space, handle },
                        compromised_since: None,
                        requested_at: ctx.now,
                    },
                    position: None,
                };
                ctx.tx
                    .put("native-secret-revoke-intent", &storage_key, &intent)?;
                Ok(intent)
            })
            .await?;
        if let Some(position) = intent.position {
            return Ok(position);
        }
        let ack: rtk_broker::wire::AuthorityAck = self
            .request(&intent.request, std::time::Duration::from_secs(30))
            .await?;
        if ack.position == 0 {
            return Err(Outcome::Malformed.into());
        }
        intent.position = Some(ack.position);
        self.endpoint
            .run(move |ctx| {
                ctx.tx.put("native-secret-revoke-intent", &key, &intent)?;
                ctx.tx
                    .put("native-secret-revoked", handle.as_bytes(), &true)
            })
            .await?;
        Ok(ack.position)
    }
}

impl Endpoint {
    /// Authenticated public identity facts for this principal, including the recovery binding
    /// and device-set chain that a second enrolled confirming device must preserve.
    pub async fn secret_identity_facts(&self) -> Result<crate::PrincipalFacts> {
        self.run(|ctx| {
            crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
        })
        .await
    }
    /// Reuse the endpoint's current authenticated rights, feed freshness, restore and andon
    /// gates; a surface may never substitute a fresh timestamp or an asserted allow boolean.
    /// The rights, andon and approval facts are returned as found: the custodian decides on
    /// them, and a surface that decides first calls [`SecretGateState::require`].
    pub async fn secret_gate_state(
        &self,
        space: SpaceId,
        right: String,
    ) -> Result<SecretGateState> {
        self.run(move |ctx| {
            crate::recovery_evidence::require_ready(ctx)?;
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let principal = ctx.principal()?;
            let record = crate::space::load(ctx.tx, space)?;
            let authority_allowed = record.policy.holds(principal, &right);
            let andon_clear = !crate::andon::in_force(ctx.tx, space, principal)?.engaged();
            let marks = crate::facts::marks(ctx.tx)?;
            let (_, revocation_as_of) = marks
                .revocation
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            Ok(SecretGateState {
                caller_is_agent: ctx.identity()?.credential.statement.kind
                    == rtk_proto::PrincipalKind::Agent,
                revoked: marks.revoked.into_iter().collect(),
                revocation_as_of,
                authority_allowed,
                andon_clear,
                approvals_satisfied: approvals_satisfied(&right),
            })
        })
        .await
    }

    /// Activation accepts only an active, separately enrolled device of this principal.
    /// Its current key comes from the authenticated device-set chain already held by the SDK.
    pub async fn secret_confirming_device(&self, device: DeviceId) -> Result<VerifyingKey> {
        self.run(move |ctx| {
            if device == ctx.inner.device {
                return Err(Outcome::SeparationRequired.into());
            }
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let devices = facts.device_set(ctx.now)?;
            let device = devices
                .device(device)
                .filter(|device| device.is_active())
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            Ok(device.current_key())
        })
        .await
    }
    /// Durable handle revocations observed in the authenticated native feed.
    pub async fn secret_is_revoked(&self, handle: rtk_types::SecretHandleId) -> Result<bool> {
        self.run(move |ctx| {
            Ok(ctx
                .tx
                .get::<bool>("native-secret-revoked", handle.as_bytes())?
                .unwrap_or(false))
        })
        .await
    }
}

/// The native authority feed's durable cursors, one per journal scope, applied through.
const FEED_CURSORS: &str = "native-authority-feed-cursors";
/// Feed rounds one refresh may take: partial snapshots and refreshes racing this one each
/// cost a round, and running out claims no freshness.
const FEED_ROUNDS: usize = 64;

enum FeedRound {
    Complete,
    Partial,
    Raced,
}

/// The stored cursors a query for `spaces` continues from: the principal, org and deployment
/// scopes, and the queried spaces. Cursors of spaces left behind are kept for a rejoin.
fn queried(cursor: &FeedCursor, spaces: &[SpaceId]) -> bool {
    match cursor.scope {
        rtk_proto::Scope::Space(space) => spaces.contains(&space),
        _ => true,
    }
}

pub(crate) async fn refresh_authority(
    endpoint: &Endpoint,
    client: &crate::BrokerClient,
) -> Result<()> {
    let mut complete = false;
    for _ in 0..FEED_ROUNDS {
        let query = endpoint
            .run(|ctx| {
                let spaces: Vec<SpaceId> = crate::space::all(ctx.tx)?
                    .into_iter()
                    .filter(|space| space.state == crate::SpaceState::Active)
                    .map(|space| space.space)
                    .collect();
                let cursors = ctx
                    .tx
                    .get::<Vec<FeedCursor>>(FEED_CURSORS, b"")?
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|cursor| queried(cursor, &spaces))
                    .collect();
                Ok(rtk_broker::endpoint_feeds::FeedQuery {
                    nonce: ctx.random(),
                    device: ctx.inner.device,
                    spaces,
                    cursors,
                })
            })
            .await?;
        let frame = client
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                "endpoint.feeds".into(),
                query.clone(),
            )
            .await?;
        let snapshot: rtk_proto::Signed<rtk_broker::endpoint_feeds::FeedSnapshot> =
            rtk_codec::from_slice(&frame.body)?;
        let round = endpoint
            .run(move |ctx| apply_feed_snapshot(ctx, &query, &snapshot))
            .await?;
        match round {
            FeedRound::Complete => {
                complete = true;
                break;
            }
            FeedRound::Partial | FeedRound::Raced => {}
        }
    }
    if !complete {
        return Err(Outcome::PolicyInputStale.into());
    }
    if endpoint.resync_pending().await? {
        for space in endpoint.spaces().await? {
            let nonce = endpoint.begin_evidence_replay(space).await?;
            let mut after = 0;
            loop {
                let frame = client
                    .domain_request(
                        rtk_proto::caps::SIGNATURE_BINDING
                            .parse()
                            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                        "endpoint.evidence".into(),
                        rtk_broker::endpoint_evidence::SyncRequest {
                            space,
                            nonce,
                            after,
                        },
                    )
                    .await?;
                let page: rtk_broker::endpoint_evidence::EvidencePage =
                    rtk_codec::from_slice(&frame.body)?;
                let proof: rtk_proto::Signed<crate::EvidenceHead> =
                    rtk_codec::from_slice(&rtk_codec::to_vec(&page.head)?)?;
                proof.verify(&endpoint.inner.trust.broker)?;
                if proof.statement.space != space || proof.statement.nonce != nonce {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let head = endpoint.replay_evidence(space, page.entries).await?;
                if head.position == proof.statement.head.position {
                    endpoint.finish_evidence_replay(proof, None).await?;
                    break;
                }
                if head.position <= after {
                    return Err(Outcome::JournalUnavailable.into());
                }
                after = head.position;
            }
        }
        endpoint.complete_resync().await?;
    }
    Ok(())
}

/// Apply one broker-signed feed snapshot and persist its cursors in the same transaction.
/// Revocations and burns journaled after the cursors are recorded; heads (and with them the
/// freshness gate) advance only when the snapshot read every scope through its head.
fn apply_feed_snapshot(
    ctx: &crate::endpoint::Ctx<'_>,
    query: &rtk_broker::endpoint_feeds::FeedQuery,
    snapshot: &rtk_proto::Signed<rtk_broker::endpoint_feeds::FeedSnapshot>,
) -> Result<FeedRound> {
    let snapshot = snapshot.verify(&ctx.inner.trust.broker)?;
    if snapshot.device != query.device
        || snapshot.nonce != query.nonce
        || snapshot.spaces != query.spaces
        || snapshot.after != query.cursors
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    let mut stored = ctx
        .tx
        .get::<Vec<FeedCursor>>(FEED_CURSORS, b"")?
        .unwrap_or_default();
    // Another refresh applied newer cursors since this query was built; ask again from them.
    if stored
        .iter()
        .filter(|cursor| queried(cursor, &query.spaces))
        .ne(query.cursors.iter())
    {
        return Ok(FeedRound::Raced);
    }
    let mut scopes = std::collections::BTreeSet::new();
    for cursor in &snapshot.cursors {
        let previous = query
            .cursors
            .iter()
            .find(|old| old.scope == cursor.scope)
            .map_or(0, |old| old.position);
        if !queried(cursor, &query.spaces)
            || cursor.position == 0
            || cursor.position < previous
            || !scopes.insert(cursor.scope)
        {
            return Err(Outcome::SignatureInvalid.into());
        }
    }
    if let Some(feeds) = &snapshot.feeds {
        let feeds: rtk_proto::Signed<crate::AuthorityFeeds> =
            rtk_codec::from_slice(&rtk_codec::to_vec(feeds)?)?;
        crate::facts::apply_feeds(ctx, feeds)?;
    }
    for handle in &snapshot.revoked_secrets {
        ctx.tx
            .put("native-secret-revoked", handle.as_bytes(), &true)?;
    }
    for burn in &snapshot.burns {
        if !query.spaces.contains(&burn.space) {
            return Err(Outcome::SignatureInvalid.into());
        }
        // As for the broker's burn notice: further disclosures of the message are held at
        // once; erasure itself still needs the authenticated tombstone (§8.6).
        ctx.tx.put(
            "native-burn-pending",
            &crate::store::seq_key(burn.space, burn.seq),
            burn,
        )?;
    }
    stored.retain(|cursor| !scopes.contains(&cursor.scope));
    stored.extend(snapshot.cursors.iter().copied());
    stored.sort_by_key(|cursor| cursor.scope);
    ctx.tx.put(FEED_CURSORS, b"", &stored)?;
    Ok(if snapshot.feeds.is_some() {
        FeedRound::Complete
    } else {
        FeedRound::Partial
    })
}
