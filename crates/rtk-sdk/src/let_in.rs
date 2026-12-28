//! Which attachment let a bridge into a space (PRD §17.6). Its end takes back the admission it
//! brought about, and no other: an agent that was a member before stays one, and so does one that
//! somebody invited by hand.
//!
//! The Add names the registration. The shared record survives expiry of the announcement and
//! travels in the anchored state handed to later members. A local note can also cover a legacy
//! admission or an end the space has not seen. It never becomes another member's evidence.
use crate::endpoint::Ctx;
use crate::store::Tx;
use crate::{Endpoint, Result};
use rtk_proto::DeviceCertificate;
use rtk_types::{DeviceId, PrincipalId, RegistrationId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const BOUND: &str = "bridge-admission";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Binding {
    registration: RegistrationId,
    // Sender chains continue across stays. The Add, not a later observer's
    // Welcome, determines which positions belong to the previous stay.
    heard_before: u64,
    // Once announced, absence from the current attachments also proves expiry to a newcomer.
    announced: bool,
}

impl Binding {
    pub(crate) fn at_add(
        tx: &Tx<'_>,
        space: SpaceId,
        device: DeviceId,
        registration: RegistrationId,
    ) -> Result<Self> {
        Ok(Self {
            registration,
            heard_before: crate::chain::load(tx, space, device)?.map_or(0, |head| head.position),
            announced: false,
        })
    }
}

pub(crate) fn bindings(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeMap<DeviceId, Binding>> {
    tx.scan::<Binding>(BOUND, space.as_bytes())?
        .into_iter()
        .map(|(key, binding)| {
            let device = crate::store::exact(&key[16..], "bridge admission")?;
            Ok((DeviceId::from_bytes(device), binding))
        })
        .collect()
}

/// Hold `bindings` in `space` and no other.
pub(crate) fn restore(
    tx: &Tx<'_>,
    space: SpaceId,
    bindings: &BTreeMap<DeviceId, Binding>,
) -> Result<()> {
    tx.delete_prefix(BOUND, space.as_bytes())?;
    for (device, binding) in bindings {
        bind(tx, space, *device, *binding)?;
    }
    Ok(())
}

pub(crate) fn bind(tx: &Tx<'_>, space: SpaceId, device: DeviceId, binding: Binding) -> Result<()> {
    tx.put(BOUND, &key(space, device), &binding)
}

/// How a member device came in, by `space ‖ device`. It lasts as long as the device is a member, also
/// across a readmission (§4.6).
const LET_IN: &str = "member-device-let-in";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct LetIn {
    /// Who committed it, and where, if this endpoint saw the admission.
    committed: Option<(DeviceId, Seq)>,
    /// The attachment it was let in for.
    pub attachment: Option<RegistrationId>,
    /// The attachment ended locally or was announced. A standing attachment always wins.
    pub over: bool,
}

fn key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

pub(crate) fn of(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<Option<LetIn>> {
    let at = key(space, device);
    let local = tx.get::<LetIn>(LET_IN, &at)?;
    let Some(binding) = tx.get::<Binding>(BOUND, &at)? else {
        return Ok(local);
    };
    let mut known = local.unwrap_or_default();
    known.over =
        binding.announced || (known.attachment == Some(binding.registration) && known.over);
    known.attachment = Some(binding.registration);
    Ok(Some(known))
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
        tx.delete(BOUND, &key(space, gone.device))?;
        tx.delete(LET_IN, &key(space, gone.device))?;
    }
    for device in adds.iter().filter(|device| !removed(device)) {
        let let_in = LetIn {
            committed: Some((committer, seq)),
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
    let own = if readmitted {
        tx.get::<LetIn>(LET_IN, &key(space, me))?
    } else {
        None
    };
    tx.delete_prefix(BOUND, space.as_bytes())?;
    tx.delete_prefix(LET_IN, space.as_bytes())?;
    own.map_or(Ok(()), |own| tx.put(LET_IN, &key(space, me), &own))
}

/// Only an approved announcement for this admission can turn absence into evidence of expiry.
pub(crate) fn announced(
    tx: &Tx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
    registration: RegistrationId,
    bridge: PrincipalId,
) -> Result<()> {
    for member in roster.iter().filter(|m| m.principal == bridge) {
        if let Some(mut binding) = tx.get::<Binding>(BOUND, &key(space, member.device))?
            && binding.registration == registration
        {
            binding.announced = true;
            bind(tx, space, member.device, binding)?;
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
    /// Whether a current device of the bridge has spoken since its admission
    /// for the bridge (§17.6). For an existing member, earlier speech counts.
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
                let before = ctx
                    .tx
                    .get::<Binding>(BOUND, &key(space, member.device))?
                    .map_or(0, |binding| binding.heard_before);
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
                if !by_another && let_in.attachment.is_none_or(|id| id == registration) {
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
