//! Signed withdrawal of broken mechanisms at this endpoint (PRD §23.4; spec 17 CN-11, CN-12).
//!
//! A release signer of the deployment withdraws a mechanism with a signed policy statement. The
//! endpoint that receives one (through the local API, or sealed in a space by another member)
//! verifies it against its release signers, keeps it for good, and passes it on into every
//! space it belongs to once, so every endpoint learns of it. From then on the endpoint refuses
//! the mechanism with `capability-withdrawn:<id>`: it leaves it out of its session offers,
//! refuses to create or join a space that requires it, and refuses every later use of it (a
//! withdrawn bound-use adapter leaves a secret that allowed only that adapter unusable until its
//! creator re-issues it). Every session, space and dispatch rests on the mandatory-security
//! mechanisms, so withdrawing one of those stops them all until a release replaces it.
use std::collections::BTreeSet;

use rtk_policy::{CapabilityWithdrawal, Withdrawals};
use rtk_proto::Signed;
use rtk_types::capabilities::CapabilityId;

use crate::endpoint::Ctx;
use crate::store::{Tx, kind};
use crate::{Endpoint, Result, SdkError};

/// The domain control that carries a withdrawal into a space.
pub(crate) const CONTROL: &str = "rtk-sdk.withdrawal";
const WITHDRAWALS: &[u8] = b"capability-withdrawals";
const RELEASE_SIGNERS: &[u8] = b"release-signers";

/// The withdrawals this endpoint applied.
pub(crate) fn withdrawals(tx: &Tx<'_>) -> Result<Withdrawals> {
    Ok(tx.get(kind::SINGLETON, WITHDRAWALS)?.unwrap_or_default())
}

/// Refuse any of `ids` that is withdrawn, with its own outcome.
pub(crate) fn require_usable<'a>(
    tx: &Tx<'_>,
    ids: impl IntoIterator<Item = &'a CapabilityId>,
) -> Result<()> {
    let withdrawals = withdrawals(tx)?;
    for id in ids {
        withdrawals.check(id).map_err(SdkError::Outcome)?;
    }
    Ok(())
}

/// Check a locally selected mechanism, including template IDs that need no session offer.
pub(crate) fn require_named(tx: &Tx<'_>, name: &str) -> Result<()> {
    let id = name
        .parse()
        .map_err(|_| SdkError::Invalid("capability id"))?;
    require_usable(tx, [&id])
}

/// Refuse while a mandatory-security mechanism is withdrawn here: nothing that rests on it goes on
/// without it, and nothing is negotiated in its place (§23.4).
pub(crate) fn require_mandatory(tx: &Tx<'_>) -> Result<()> {
    let withdrawals = withdrawals(tx)?;
    for def in rtk_proto::mandatory() {
        withdrawals
            .check(&def.capability_id())
            .map_err(SdkError::Outcome)?;
    }
    Ok(())
}

/// The release signers this deployment named, and those the endpoint was opened with.
pub(crate) fn release_signers(ctx: &Ctx<'_>) -> Result<Vec<rtk_crypto::VerifyingKey>> {
    let mut signers: Vec<rtk_crypto::VerifyingKey> = ctx
        .tx
        .get(kind::SINGLETON, RELEASE_SIGNERS)?
        .unwrap_or_default();
    signers.extend(ctx.inner.trust.release_signers.iter().cloned());
    Ok(signers)
}

/// Apply `signed`; when it withdrew something new here, keep it and pass it into every space
/// this endpoint belongs to.
fn apply(ctx: &mut Ctx<'_>, signed: &Signed<CapabilityWithdrawal>) -> Result<bool> {
    let mut current = withdrawals(ctx.tx)?;
    let fresh = current.apply(signed, &release_signers(ctx)?)?;
    if fresh {
        ctx.tx.put(kind::SINGLETON, WITHDRAWALS, &current)?;
        crate::identity_journal::broadcast(ctx, CONTROL, &rtk_codec::to_vec(signed)?)?;
        if !crate::consent::usable(ctx)? {
            for record in crate::space::all(ctx.tx)?
                .into_iter()
                .filter(crate::space::SpaceRecord::is_operational)
            {
                if let Err(outcome) =
                    crate::receive::verdict(crate::derivation::publish_withdrawal(ctx, &record))?
                {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Consent,
                        "bridge sync must retry consent removal",
                        space = record.space,
                        outcome
                    );
                }
            }
        }
    }
    Ok(fresh)
}

/// Pass every withdrawal this endpoint holds into `space`: a member admitted there after a
/// withdrawal reached the space still learns of it (§23.4). Applying one is idempotent, so a
/// member that already holds it only ignores it.
pub(crate) fn republish(ctx: &mut Ctx<'_>, space: rtk_types::SpaceId) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    for signed in withdrawals(ctx.tx)?.statements() {
        crate::outbox::queue(
            ctx,
            crate::Compose::new(
                space,
                record.main_thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: CONTROL.into(),
                    body: rtk_codec::to_vec(signed)?,
                }),
            ),
        )?;
    }
    Ok(())
}

/// A withdrawal another member sealed into a space: applied as one this endpoint received
/// directly. Its authority is the release signer's signature, not the sender's.
pub(crate) fn receive(ctx: &mut Ctx<'_>, bytes: &[u8]) -> Result<()> {
    let signed: Signed<CapabilityWithdrawal> = rtk_codec::from_slice(bytes)?;
    apply(ctx, &signed).map(|_| ())
}

impl Endpoint {
    /// Take the release signers the deployment names, in place of those named before. A withdrawal
    /// applied under an earlier one stays.
    pub async fn configure_release_signers(
        &self,
        signers: Vec<rtk_crypto::VerifyingKey>,
    ) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(kind::SINGLETON, RELEASE_SIGNERS, &signers))
            .await
    }

    /// Apply a release signer's withdrawal of a broken mechanism (§23.4). Returns whether it
    /// withdrew something not withdrawn here before; either way the mechanism is refused from
    /// now on.
    pub async fn withdraw_capability(&self, signed: Signed<CapabilityWithdrawal>) -> Result<bool> {
        self.run_changed(move |ctx| apply(ctx, &signed)).await
    }

    /// The withdrawal statements this endpoint applied.
    pub async fn withdrawals(&self) -> Result<Vec<Signed<CapabilityWithdrawal>>> {
        self.run(|ctx| Ok(withdrawals(ctx.tx)?.statements().cloned().collect()))
            .await
    }

    /// Refuse a use of a withdrawn mechanism: what a use boundary checks before every use.
    pub async fn require_mechanisms(&self, ids: Vec<CapabilityId>) -> Result<()> {
        self.run(move |ctx| require_usable(ctx.tx, &ids)).await
    }

    /// Check the registry name selected by a local operation (§23.4), including
    /// operations carried in a session frame for a different capability.
    pub async fn require_mechanism(&self, name: &'static str) -> Result<()> {
        self.run(move |ctx| require_named(ctx.tx, name)).await
    }

    /// The capabilities this endpoint offers a broker now: the ones it supports, less the
    /// withdrawn. With a mandatory one withdrawn it offers nothing: no session is established.
    pub(crate) async fn offered_capabilities(&self) -> Result<BTreeSet<CapabilityId>> {
        let mut supported = self.inner.supported.clone();
        // Session capability only. MLS membership does not require a particular store.
        if let Some(def) = rtk_types::capabilities::lookup(rtk_types::capabilities::STORE_E1)
            && !def.is_withdrawn()
        {
            supported.insert(def.capability_id());
        }
        self.run(move |ctx| {
            require_mandatory(ctx.tx)?;
            let withdrawals = withdrawals(ctx.tx)?;
            Ok(supported
                .into_iter()
                .filter(|id| !withdrawals.is_withdrawn(id))
                .collect())
        })
        .await
    }
}

impl crate::BrokerClient {
    /// End the principal's broker-owned pings after a signed withdrawal (§17.3, §23.4).
    /// The broker retains the registrations even if their local declarations burn.
    pub async fn retire_withdrawn_pings(&self) -> Result<()> {
        // Older clients marked a refused journal read as complete. Recheck those spaces.
        const DONE: &str = "withdrawn-pings-retired-v2";
        let spaces = self
            .endpoint
            .run(|ctx| {
                let id = "webhook.ping"
                    .parse()
                    .map_err(|_| SdkError::Invalid("ping capability"))?;
                if !withdrawals(ctx.tx)?.is_withdrawn(&id) {
                    return Err(rtk_types::Outcome::PolicyDenied.into());
                }
                let mut spaces = Vec::new();
                for record in crate::space::all(ctx.tx)? {
                    if record.is_followed() && !ctx.tx.exists(DONE, record.space.as_bytes())? {
                        spaces.push(record.space);
                    }
                }
                Ok(spaces)
            })
            .await?;
        let mut failure = None;
        for space in spaces {
            match self.retire_space_pings(space).await {
                Ok(()) => {
                    self.endpoint
                        .run(move |ctx| ctx.tx.put(DONE, space.as_bytes(), &true))
                        .await?;
                }
                Err(error) => failure = Some(error),
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn retire_space_pings(&self, space: rtk_types::SpaceId) -> Result<()> {
        use rtk_broker::wire::{OwnPings, OwnPingsResult, WebhookRemove, WebhookRemoved};
        const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
        let pings: OwnPingsResult = self.request(&OwnPings { space }, WAIT).await?;
        for registration in pings.registrations {
            self.request::<_, WebhookRemoved>(
                &WebhookRemove {
                    space,
                    registration,
                },
                WAIT,
            )
            .await?;
        }
        Ok(())
    }
}
