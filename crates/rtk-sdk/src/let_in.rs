//! Which attachment let a bridge into a space (PRD §17.6). Its end takes back the admission it
//! brought about, and no other: an agent that was a member before stays one, and so does one that
//! somebody invited by hand.
//!
//! Every member that is there when a device is added keeps which device committed that, and where.
//! Once an attachment is announced, that tells whether it let its bridge in: the attacher's device
//! committed the admission, after the approvals were sequenced. An attachment always has one that the
//! attacher did not give, so nobody can claim to have let in a member that was there before. The
//! attacher's own device and the bridge's know it of an attachment too that the space never took. Who
//! came later does not know it, and does nothing.
//!
//! None of this is part of the state that members agree on.
use crate::endpoint::Ctx;
use crate::store::Tx;
use crate::{Endpoint, Result};
use rtk_proto::DeviceCertificate;
use rtk_types::{DeviceId, PrincipalId, RegistrationId, Seq, SpaceId};
use serde::{Deserialize, Serialize};

/// How a member device came in, by `space ‖ device`. It lasts as long as the device is a member, also
/// across a readmission (§4.6).
const LET_IN: &str = "member-device-let-in";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct LetIn {
    /// The device continues its chain across stays. Earlier positions do not
    /// show it collected this Welcome.
    heard_before: u64,
    /// Who committed it, and where, if this endpoint saw the admission.
    committed: Option<(DeviceId, Seq)>,
    /// The attachment it was let in for.
    pub attachment: Option<RegistrationId>,
    /// This device knows that the attachment is over, whatever the space's state says of it.
    pub over: bool,
}

fn key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

pub(crate) fn of(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<Option<LetIn>> {
    tx.get(LET_IN, &key(space, device))
}

/// Follow the member devices across the commit of `committer` at `seq`. One that is both in `adds`
/// and in `removes` was readmitted with a fresh leaf: it is in as it was.
pub(crate) fn members_changed(
    tx: &Tx<'_>,
    space: SpaceId,
    (committer, seq): (DeviceId, Seq),
    adds: &[DeviceId],
    removes: &[DeviceCertificate],
) -> Result<()> {
    let removed = |device: &DeviceId| removes.iter().any(|gone| gone.device == *device);
    for gone in removes.iter().filter(|gone| !adds.contains(&gone.device)) {
        tx.delete(LET_IN, &key(space, gone.device))?;
    }
    for device in adds.iter().filter(|device| !removed(device)) {
        let let_in = LetIn {
            committed: Some((committer, seq)),
            heard_before: crate::chain::load(tx, space, *device)?.map_or(0, |head| head.position),
            ..LetIn::default()
        };
        tx.put(LET_IN, &key(space, *device), &let_in)?;
    }
    Ok(())
}

/// This device joined `space`, or came back to it: who came and went before, it did not see. How it
/// came in itself it still knows if it was `readmitted`.
pub(crate) fn joined(ctx: &Ctx<'_>, space: SpaceId, readmitted: bool) -> Result<()> {
    let (tx, me) = (ctx.tx, ctx.inner.device);
    let own = if readmitted { of(tx, space, me)? } else { None };
    tx.delete_prefix(LET_IN, space.as_bytes())?;
    // A checkpoint we received on joining can include earlier stays too.
    for head in crate::chain::heads(tx, space)? {
        if head.sender != me {
            let entry = LetIn {
                heard_before: head.position,
                ..LetIn::default()
            };
            tx.put(LET_IN, &key(space, head.sender), &entry)?;
        }
    }
    own.map_or(Ok(()), |own| tx.put(LET_IN, &key(space, me), &own))
}

/// The space took `registration`, which `attacher` declared and whose last approval was sequenced at
/// `approved`: note it where it let `bridge` in.
pub(crate) fn announced(
    tx: &Tx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
    (registration, bridge, attacher): (RegistrationId, PrincipalId, DeviceId),
    approved: Seq,
) -> Result<()> {
    for member in roster.iter().filter(|m| m.principal == bridge) {
        let Some(mut let_in) = of(tx, space, member.device)? else {
            continue;
        };
        let by_it = |(by, seq): (DeviceId, Seq)| by == attacher && approved < seq;
        if let_in.attachment.is_none() && let_in.committed.is_some_and(by_it) {
            let_in.attachment = Some(registration);
            tx.put(LET_IN, &key(space, member.device), &let_in)?;
        }
    }
    Ok(())
}

/// Whether `principal` is a person, as far as this device knows it.
pub(crate) fn is_person(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<bool>> {
    let kind = if principal == ctx.principal()? {
        Some(ctx.identity()?.credential.statement.kind)
    } else {
        crate::facts::load(ctx.tx, principal)?.map(|facts| facts.credential.statement.kind)
    };
    Ok(kind.map(|kind| kind == rtk_proto::PrincipalKind::Human))
}

impl Endpoint {
    /// Whether this device heard a current device of the bridge speak during
    /// its present stay in the space (§17.6).
    pub async fn heard_bridge_this_stay(
        &self,
        space: SpaceId,
        bridge: PrincipalId,
    ) -> Result<bool> {
        self.run(move |ctx| {
            for member in crate::space::shown_roster(ctx, space)? {
                if member.principal != bridge {
                    continue;
                }
                let before = of(ctx.tx, space, member.device)?
                    .unwrap_or_default()
                    .heard_before;
                if crate::chain::load(ctx.tx, space, member.device)?
                    .is_some_and(|head| head.position > before)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }

    /// Remember that `registration` let the devices of `bridge` into `space`: said by the endpoint
    /// that admitted them for it, and by the bridge itself. What is known of a device already stays,
    /// and whom another device let in did not come in by this endpoint.
    pub async fn note_let_in(
        &self,
        space: SpaceId,
        registration: RegistrationId,
        bridge: PrincipalId,
    ) -> Result<()> {
        self.run(move |ctx| {
            for member in crate::space::roster(ctx, space)? {
                if member.principal != bridge {
                    continue;
                }
                let mut let_in = of(ctx.tx, space, member.device)?.unwrap_or_default();
                let by_another = let_in
                    .committed
                    .is_some_and(|(by, _)| by != ctx.inner.device);
                if let_in.attachment.is_none() && !by_another {
                    let_in.attachment = Some(registration);
                    ctx.tx.put(LET_IN, &key(space, member.device), &let_in)?;
                }
            }
            Ok(())
        })
        .await
    }

    /// The attachment that let this device into `space`, where it is known.
    pub async fn let_in_by(&self, space: SpaceId) -> Result<Option<RegistrationId>> {
        let device = self.device();
        self.run(move |ctx| Ok(of(ctx.tx, space, device)?.and_then(|let_in| let_in.attachment)))
            .await
    }

    /// Remember that `registration` is over, which the space may never hear: whom it let in has to
    /// leave ([`Endpoint::departures`]), unless another attachment stands for them.
    pub async fn note_attachment_over(
        &self,
        space: SpaceId,
        registration: RegistrationId,
    ) -> Result<()> {
        self.run(move |ctx| {
            for (at, mut let_in) in ctx.tx.scan::<LetIn>(LET_IN, space.as_bytes())? {
                if let_in.attachment == Some(registration) && !let_in.over {
                    let_in.over = true;
                    ctx.tx.put(LET_IN, &at, &let_in)?;
                }
            }
            Ok(())
        })
        .await
    }

    /// Whether `principal` is known here to be a person. Nobody attaches a person as a bridge.
    pub async fn is_known_person(&self, principal: PrincipalId) -> Result<bool> {
        self.run(move |ctx| Ok(is_person(ctx, principal)? == Some(true)))
            .await
    }
}
