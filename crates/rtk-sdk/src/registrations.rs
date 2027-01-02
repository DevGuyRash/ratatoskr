//! §3.5, §7.10, §17.3 and §17.6. Count subscriptions separately from deliveries.
//! Two notify schedules can share the same destination in one member's list.
use crate::{Result, endpoint::Ctx};
use rtk_labels::inventory::{DestinationId, DestinationKind, EgressDeclaration};
use rtk_proto::Signed;
use rtk_types::{DeviceId, PrincipalId, RegistrationId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const NOTIFY_CONTROL: &str = "rtk-bridges.registration";
const TABLE: &str = "export-registration";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    /// The registrant's place in the space ([`crate::chain::slot`]).
    device: DeviceId,
    id: RegistrationId,
    destination: DestinationId,
    expires: Timestamp,
    notify: bool,
    removed: bool,
}

impl Registration {
    pub(crate) fn save(&self, ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
        let key = [
            space.as_bytes().as_slice(),
            self.device.as_bytes(),
            self.id.as_bytes(),
        ]
        .concat();
        if !ctx.tx.exists(TABLE, &key)? {
            ctx.tx.put(TABLE, &key, self)?;
        }
        Ok(())
    }
}

pub(crate) fn webhook(ctx: &Ctx<'_>, config: &rtk_webhooks::registration::Config) -> Result<()> {
    let Ok(destination) = config.inventory_destination() else {
        return Ok(());
    };
    Registration {
        device: crate::chain::slot(ctx.tx, config.space, config.registrant, config.device)?,
        id: config.id,
        destination: destination.id,
        expires: config.expires,
        notify: false,
        removed: false,
    }
    .save(ctx, config.space)
}

pub(crate) fn notify(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    body: &[u8],
) -> Result<()> {
    let place = crate::chain::slot(ctx.tx, space, sender, device)?;
    // Withdrawing a schedule does not withdraw a destination another schedule uses.
    if let Ok(id) = rtk_codec::from_slice::<RegistrationId>(body) {
        let key = [space.as_bytes().as_slice(), place.as_bytes(), id.as_bytes()].concat();
        if let Some(mut row) = ctx.tx.get::<Registration>(TABLE, &key)?
            && row.notify
        {
            row.removed = true;
            ctx.tx.put(TABLE, &key, &row)?;
        }
        return Ok(());
    }
    let Ok(d) = rtk_codec::from_slice::<crate::BridgeDeclaration>(body) else {
        return Ok(());
    };
    if (d.space, d.registrant, d.device) != (space, sender, device)
        || !matches!(d.destination.kind, DestinationKind::Notify { .. })
        || d.destination.expected_id().ok() != Some(d.destination.id)
    {
        return Ok(());
    }
    Registration {
        device: place,
        id: d.registration,
        destination: d.destination.id,
        expires: d.expires,
        notify: true,
        removed: false,
    }
    .save(ctx, space)
}

pub(crate) fn rows(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<Registration>> {
    Ok(ctx
        .tx
        .scan(TABLE, space.as_bytes())?
        .into_iter()
        .map(|(_, row)| row)
        .collect())
}

/// The destinations in `space` that this device registered and whose every registration ended.
pub(crate) fn ended(ctx: &Ctx<'_>, space: SpaceId) -> Result<BTreeSet<DestinationId>> {
    let place = crate::chain::own_slot(ctx, space)?;
    let own = rows(ctx, space)?
        .into_iter()
        .filter(|row| row.device == place);
    let (mut live, mut ended) = (BTreeSet::new(), BTreeSet::new());
    for row in own {
        // Two notify schedules can share one destination.
        if row.removed || row.expires <= ctx.now {
            ended.insert(row.destination);
        } else {
            live.insert(row.destination);
        }
    }
    ended.retain(|destination| !live.contains(destination));
    Ok(ended)
}

pub(crate) fn count(
    ctx: &Ctx<'_>,
    space: SpaceId,
    declarations: &[(Seq, Signed<EgressDeclaration>)],
    exported: &mut rtk_labels::ledger::ExportedObjects,
) -> Result<()> {
    let mut destinations = std::collections::BTreeMap::new();
    let mut bridges = BTreeSet::new();
    for (_, signed) in declarations {
        let d = &signed.statement;
        let place = crate::chain::slot(ctx.tx, space, d.member, d.device)?;
        for destination in &d.destinations {
            let name = match &destination.kind {
                DestinationKind::Notify { .. } => "notify registration",
                DestinationKind::EgressWebhook => "egress webhook",
                DestinationKind::Bridge { platform, .. } => {
                    bridges.insert((d.member, platform.as_str(), destination.id));
                    continue;
                }
                _ => continue,
            };
            destinations.insert((place, destination.id), name);
        }
    }
    let mut counted = BTreeSet::new();
    let mut add = |name: &str, expires: Timestamp, removed: bool| {
        if expires <= ctx.now || removed {
            *exported.historical.entry(name.into()).or_default() += 1;
            if removed && expires > ctx.now {
                *exported.revoked.entry(name.into()).or_default() += 1;
            }
        } else {
            *exported.live.entry(name.into()).or_default() += 1;
        }
    };
    for row in rows(ctx, space)? {
        let key = (row.device, row.destination);
        counted.insert(key);
        add(
            if row.notify {
                "notify registration"
            } else {
                "egress webhook"
            },
            row.expires,
            row.removed || !destinations.contains_key(&key),
        );
    }
    let standing = crate::bridge_approval::standing(ctx, space)?
        .into_iter()
        .map(|r| r.attachment.registration)
        .collect::<BTreeSet<_>>();
    let held = crate::bridge_approval::held(ctx.tx, space)?;
    for row in held.values() {
        add(
            "bridge registration",
            row.attachment.expires,
            !standing.contains(&row.attachment.registration),
        );
    }
    // A member can also publish a destination directly, without an attachment control.
    for (key, name) in destinations {
        if !counted.contains(&key) {
            *exported.live.entry(name.into()).or_default() += 1;
        }
    }
    for (member, platform, _) in bridges {
        if !held
            .values()
            .any(|r| r.attachment.bridge == member && r.attachment.platform == platform)
        {
            *exported
                .live
                .entry("bridge registration".into())
                .or_default() += 1;
        }
    }
    Ok(())
}

/// Resolve only names the space itself declared. The sink URL stays out of a message view.
pub(crate) fn recipient(ctx: &Ctx<'_>, space: SpaceId, id: RegistrationId) -> Result<String> {
    if let Some(held) = crate::bridge_approval::held(ctx.tx, space)?.get(&id) {
        return Ok(format!("{} bridge {id}", held.attachment.platform));
    }
    if let Some(row) = rows(ctx, space)?.into_iter().find(|r| r.id == id) {
        for signed in crate::egress::declarations(ctx, space)? {
            let d = signed.declaration();
            if crate::chain::slot(ctx.tx, space, d.member, d.device)? != row.device {
                continue;
            }
            if let Some(destination) = d
                .destinations
                .iter()
                .find(|dest| dest.id == row.destination)
            {
                return Ok(if row.notify {
                    format!("{} registration {id}", destination.name)
                } else {
                    destination.name.clone()
                });
            }
        }
    }
    Ok(format!("registration {id}"))
}
