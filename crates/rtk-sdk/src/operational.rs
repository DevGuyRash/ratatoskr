//! Deployment defaults consumed by endpoint drivers (PRD §25 C1; Appendix I).
use crate::{
    Endpoint, Result,
    endpoint::Ctx,
    store::{Tx, kind},
};
use rtk_types::OperationalDefaults;
const KEY: &[u8] = b"operational-defaults";
impl Ctx<'_> {
    pub(crate) fn operational(&self) -> Result<OperationalDefaults> {
        load(self.tx)
    }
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
}
