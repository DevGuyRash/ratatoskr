//! Deployment defaults consumed by endpoint drivers (PRD §25 C1; Appendix I), and the security
//! bounds the deployment chose (§3.9).
use crate::{
    Endpoint, Result,
    endpoint::Ctx,
    store::{Tx, kind},
};
use rtk_env::log::{Step, note};
use rtk_types::{OperationalDefaults, SecurityBounds};
const KEY: &[u8] = b"operational-defaults";
const BOUNDS: &[u8] = b"security-bounds";
impl Ctx<'_> {
    pub(crate) fn operational(&self) -> Result<OperationalDefaults> {
        load(self.tx)
    }
    /// The security bounds this deployment holds its endpoints to. Every check of one takes it
    /// from here, so a stricter setting counts for what was received and stored before it too.
    pub(crate) fn bounds(&self) -> Result<SecurityBounds> {
        bounds(self.tx)
    }
}
/// `record` as this endpoint judges a newcomer it is about to admit: by the space's policy, and by
/// its own deployment's where that asks for more. An admission that is sequenced already is judged
/// by the space's policy alone, the same by every member (§4.3).
pub(crate) fn admitting(
    tx: &Tx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<crate::space::SpaceRecord> {
    let bounds = bounds(tx)?;
    let mut held = record.clone();
    held.policy.kt_max_staleness = bounds.kt_staleness_in(held.policy.kt_max_staleness);
    held.policy.witness_k = bounds.kt_witnesses_in(held.policy.witness_k);
    Ok(held)
}
pub(crate) fn bounds(tx: &Tx<'_>) -> Result<SecurityBounds> {
    Ok(tx.get(kind::SINGLETON, BOUNDS)?.unwrap_or_default())
}
pub(crate) fn load(tx: &Tx<'_>) -> Result<OperationalDefaults> {
    Ok(tx.get(kind::SINGLETON, KEY)?.unwrap_or_default())
}
impl Endpoint {
    /// Replace the deployment choices atomically. Already sequenced policies retain their
    /// explicit values; newly planned work uses these defaults.
    pub async fn configure_operational_defaults(
        &self,
        settings: OperationalDefaults,
    ) -> Result<()> {
        settings.validate()?;
        self.run(move |ctx| {
            if load(ctx.tx)? == settings {
                return Ok(());
            }
            ctx.tx.put(kind::SINGLETON, KEY, &settings)
        })
        .await
    }
    pub async fn operational_defaults(&self) -> Result<OperationalDefaults> {
        self.run(|ctx| ctx.operational()).await
    }
    /// Hold this endpoint to the deployment's security bounds from its next decision on.
    pub async fn configure_security_bounds(&self, chosen: SecurityBounds) -> Result<()> {
        self.run(move |ctx| {
            let chosen = chosen.checked()?;
            if ctx.bounds()? == chosen {
                return Ok(());
            }
            note!(
                Info,
                Step::Policy,
                "took the deployment's security bounds",
                kt_max_staleness = chosen.kt_max_staleness(),
                revocation_feed_freshness = chosen.revocation_feed_freshness(),
                consent_freshness = chosen.consent_freshness(),
                burn_sync_max_staleness = chosen.burn_sync_max_staleness(),
                witnesses = chosen.kt_witness_k()
            );
            ctx.tx.put(kind::SINGLETON, BOUNDS, &chosen)
        })
        .await
    }
    pub async fn security_bounds(&self) -> Result<SecurityBounds> {
        self.run(|ctx| ctx.bounds()).await
    }
}
