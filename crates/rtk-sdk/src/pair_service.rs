//! A dedicated original sequencer for one bridged conversation (§6.11, §17.6, §18.4).
//! Each party installs the same two pins and roles independently before creation. The
//! invitation names the pair server. It cannot supply or replace the local trust anchor.
use crate::endpoint::Ctx;
use crate::provision::RemoteBrokerProvision;
use crate::store::{Tx, kind};
use crate::{Endpoint, Invitation, Result, SpaceKind};
use rtk_crypto::VerifyingKey;
use rtk_proto::BrokerId;
use rtk_types::{Outcome, SpaceId};
use serde::{Deserialize, Serialize};

const SERVICE: &[u8] = b"pair-service";
const BOUND: &[u8] = b"pair-space";
const CONFIRMED: &str = "pair-confirmed";

/// Operator-approved provisioning for the bridge and the counterpart. It carries
/// only the public transport and the parties already named by the invitation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairService {
    pub home: VerifyingKey,
    pub service: RemoteBrokerProvision,
    pub pair: SpaceKind,
}

impl Endpoint {
    /// Install a single dedicated original service. Refuse rebinding on reopen.
    pub async fn provision_pair(
        &self,
        home: RemoteBrokerProvision,
        pin: PairService,
    ) -> Result<()> {
        home.validate()?;
        pin.service.validate()?;
        let SpaceKind::BridgedPair {
            bridge,
            counterpart,
            ..
        } = &pin.pair
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        pin.pair.initial_group(*bridge, false)?;
        let parties = [*bridge, *counterpart];
        self.run(move |ctx| {
            if ctx.delegate.is_some()
                || !parties.contains(&ctx.principal()?)
                || home.broker != ctx.inner.trust.broker
                || pin.home != home.broker
                || pin.service.anchor != home.anchor
                || pin.service.broker == home.broker
                || pin.service.origin() == home.origin()
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(old) = service(ctx.tx)? {
                return if pin == old {
                    Ok(())
                } else {
                    Err(Outcome::Fenced.into())
                };
            }
            if crate::space::all(ctx.tx)?
                .iter()
                .any(|record| record.policy.kind == pin.pair)
            {
                return Err(Outcome::Fenced.into());
            }
            ctx.tx.put(kind::SINGLETON, SERVICE, &pin)
        })
        .await
    }

    /// The original, operator-pinned route survives a change of signing key.
    pub async fn pair_service(&self, space: SpaceId) -> Result<Option<PairService>> {
        self.run(move |ctx| bound(ctx.tx, space)).await
    }
}

fn service(tx: &Tx<'_>) -> Result<Option<PairService>> {
    tx.get(kind::SINGLETON, SERVICE)
}

pub(crate) fn space(tx: &Tx<'_>) -> Result<Option<SpaceId>> {
    tx.get(kind::SINGLETON, BOUND)
}

fn bound(tx: &Tx<'_>, id: SpaceId) -> Result<Option<PairService>> {
    if space(tx)? != Some(id) {
        return Ok(None);
    }
    Ok(Some(service(tx)?.ok_or(Outcome::Fenced)?))
}

pub(crate) fn original(tx: &Tx<'_>, id: SpaceId) -> Result<Option<VerifyingKey>> {
    Ok(bound(tx, id)?.map(|pin| pin.service.broker))
}

fn configured(ctx: &Ctx<'_>, id: SpaceId, kind: &SpaceKind) -> Result<Option<BrokerId>> {
    if !matches!(kind, SpaceKind::BridgedPair { .. }) {
        return Ok(None);
    }
    let Some(pin) = service(ctx.tx)? else {
        return Ok(None);
    };
    if &pin.pair != kind {
        if let (
            SpaceKind::BridgedPair { bridge, platform, platform_user, counterpart, .. },
            SpaceKind::BridgedPair { bridge: b, platform: p, platform_user: u, counterpart: q, .. },
        ) = (kind, &pin.pair)
            && (bridge, platform, platform_user, counterpart) == (b, p, u, q)
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        return Ok(None);
    }
    if ctx.inner.trust.broker != pin.home || space(ctx.tx)?.is_some_and(|held| held != id) {
        return Err(Outcome::Fenced.into());
    }
    Ok(Some(BrokerId::from_key(&pin.service.broker)))
}

pub(crate) fn bind(ctx: &Ctx<'_>, id: SpaceId, pair: &SpaceKind) -> Result<()> {
    if configured(ctx, id, pair)?.is_some() && space(ctx.tx)?.is_none() {
        if crate::space::find(ctx.tx, id)?.is_some()
            || crate::sequencer::partner(ctx.tx, id)?.is_some()
        {
            return Err(Outcome::Fenced.into());
        }
        ctx.tx.put(kind::SINGLETON, BOUND, &id)?;
        ctx.inner.route_change.send_replace(());
    }
    Ok(())
}

pub(crate) fn invited(
    ctx: &Ctx<'_>,
    invitation: &Invitation,
) -> Result<Option<crate::sequencer::Partner>> {
    if let Some(id) = configured(ctx, invitation.space, &invitation.policy.kind)? {
        if invitation.sequencer != Some(id) {
            return Err(Outcome::NotAdmitted.into());
        }
        return Ok(None);
    }
    if space(ctx.tx)? == Some(invitation.space) {
        return Err(Outcome::Fenced.into());
    }
    crate::sequencer::named(ctx, invitation.sequencer)
}

// An accepted send can raise only its own server's floor. Home also checks
// the device-wide hardware counter, independently of this per-space register.
pub(crate) fn confirmed(tx: &Tx<'_>, id: SpaceId) -> Result<u64> {
    Ok(tx.get(CONFIRMED, id.as_bytes())?.unwrap_or(0))
}

pub(crate) fn record(tx: &Tx<'_>, id: SpaceId, generation: u64) -> Result<()> {
    if confirmed(tx, id)? < generation {
        tx.put(CONFIRMED, id.as_bytes(), &generation)?;
    }
    Ok(())
}
