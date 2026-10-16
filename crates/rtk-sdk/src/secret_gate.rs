//! Value-free identity and authority facts for the daemon's §7.11 custodian driver.
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::VerifyingKey;
use rtk_types::{DeviceId, Outcome, SpaceId, Timestamp};

pub struct SecretGateState {
    pub caller_is_agent: bool,
    pub revoked: Vec<Vec<u8>>,
    pub revocation_as_of: Timestamp,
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
            .await?;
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
            if !record.policy.holds(principal, &right)
                || crate::andon::in_force(ctx.tx, space, principal)?.engaged()
            {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::identity_journal::require_right(ctx, &right)?;
            let marks = crate::facts::marks(ctx.tx)?;
            let (_, revocation_as_of) = marks
                .revocation
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            Ok(SecretGateState {
                caller_is_agent: ctx.identity()?.credential.statement.kind
                    == rtk_proto::PrincipalKind::Agent,
                revoked: marks.revoked.into_iter().collect(),
                revocation_as_of,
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

pub(crate) async fn refresh_authority(
    endpoint: &Endpoint,
    client: &crate::BrokerClient,
) -> Result<()> {
    let query = endpoint
        .run(|ctx| {
            Ok(rtk_broker::endpoint_feeds::FeedQuery {
                nonce: ctx.random(),
                device: ctx.inner.device,
                spaces: crate::space::all(ctx.tx)?
                    .into_iter()
                    .filter(|space| space.state == crate::SpaceState::Active)
                    .map(|space| space.space)
                    .collect(),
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
    endpoint
        .run(move |ctx| {
            let snapshot = snapshot.verify(&ctx.inner.trust.broker)?;
            if snapshot.device != query.device
                || snapshot.nonce != query.nonce
                || snapshot.spaces != query.spaces
            {
                return Err(Outcome::SignatureInvalid.into());
            }
            let feeds: rtk_proto::Signed<crate::AuthorityFeeds> =
                rtk_codec::from_slice(&rtk_codec::to_vec(&snapshot.feeds)?)?;
            crate::facts::apply_feeds(ctx, feeds)?;
            for handle in &snapshot.revoked_secrets {
                ctx.tx
                    .put("native-secret-revoked", handle.as_bytes(), &true)?;
            }
            Ok(())
        })
        .await?;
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
