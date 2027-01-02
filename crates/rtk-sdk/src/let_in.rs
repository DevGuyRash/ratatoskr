//! Which attachment let a bridge into a space (PRD §17.6). Its end takes back the admission it
//! brought about, and no other: an agent that was a member before stays one, and so does one that
//! somebody invited by hand.
//!
//! The Add names the registration. The shared record survives expiry of the announcement and
//! travels in the anchored state handed to later members. A local note can also cover an end
//! the space has not seen. It never becomes another member's evidence.
use crate::chain::ChainState;
use crate::endpoint::Ctx;
use crate::store::Tx;
use crate::{Endpoint, Result};
use rtk_proto::DeviceCertificate;
use rtk_types::{DeviceId, DurationMs, PrincipalId, RegistrationId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const BOUND: &str = "bridge-admission";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Binding {
    registration: Option<RegistrationId>,
    // Chains continue across stays. Keep the link too, so a changed
    // position cannot turn equality with the checkpoint into inequality.
    pub(crate) heard_before: ChainState,
    // Another device spoke and left during this principal's continuous stay.
    spoke_on: Option<DeviceId>,
    // Once announced, absence from the current attachments also proves expiry to a newcomer.
    announced: bool,
}

impl Binding {
    pub(crate) fn at_add(
        tx: &Tx<'_>,
        space: SpaceId,
        device: DeviceId,
        registration: Option<RegistrationId>,
    ) -> Result<Option<Self>> {
        let before = crate::chain::load(tx, space, device)?.unwrap_or(ChainState::GENESIS);
        // A first invitation by hand needs no record.
        Ok(
            (registration.is_some() || before.position != 0).then_some(Self {
                registration,
                heard_before: before,
                spoke_on: None,
                announced: false,
            }),
        )
    }

    pub(crate) fn agrees_with(
        self,
        tx: &Tx<'_>,
        member: &DeviceCertificate,
        heads: &[rtk_proto::ChainHead],
    ) -> Result<bool> {
        let head = |sender| {
            heads
                .binary_search_by_key(&sender, |h| h.sender)
                .ok()
                .map(|i| heads[i])
        };
        if let Some(other) = self.spoke_on
            && (head(other).is_none_or(|h| h.position == 0)
                || crate::facts::principal_of(tx, other)?.is_some()
                    && !crate::facts::has_device(tx, member.principal, other)?)
        {
            return Ok(false);
        }
        let current = head(member.device).map_or(ChainState::GENESIS, |h| ChainState {
            position: h.position,
            link: h.link,
        });
        let before = self.heard_before;
        Ok(before.position <= current.position
            && (before.position == current.position) == (before.link == current.link)
            && (before.position == 0) == (before.link == rtk_proto::ChainLink::GENESIS))
    }
}

fn speaker(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<Option<DeviceId>> {
    let binding = tx.get::<Binding>(BOUND, &key(space, device))?;
    if let Some(other) = binding.and_then(|b| b.spoke_on) {
        return Ok(Some(other));
    }
    let before = binding.map_or(0, |b| b.heard_before.position);
    Ok(crate::chain::load(tx, space, device)?
        .filter(|head| head.position > before)
        .map(|_| device))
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

/// How a member device came in, by the space and its place there ([`crate::chain::slot`]). It lasts as long as the device is a member, also
/// across a readmission (§4.6).
const LET_IN: &str = "member-device-let-in";
/// How long after the admission an attachment can still be announced. The approvals it rests on
/// count for minutes, so one that nobody announced by then failed.
const ANNOUNCED_WITHIN: DurationMs = DurationMs::from_hours(1);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct LetIn {
    /// Who committed it, and where, if this endpoint saw the admission.
    committed: Option<(DeviceId, Seq)>,
    /// The attachment it was let in for.
    pub attachment: Option<RegistrationId>,
    /// The attachment ended locally or was announced. A standing attachment always wins.
    pub over: bool,
    /// When it came in, or when this device did and found it there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<Timestamp>,
}

fn key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

/// How `device` came in, as this device knows it at `now`.
pub(crate) fn of(
    tx: &Tx<'_>,
    space: SpaceId,
    device: DeviceId,
    now: Timestamp,
) -> Result<Option<LetIn>> {
    let at = key(space, device);
    let local = tx.get::<LetIn>(LET_IN, &at)?;
    let Some(Binding {
        registration: Some(id),
        announced,
        ..
    }) = tx.get::<Binding>(BOUND, &at)?
    else {
        return Ok(local);
    };
    let mut known = local.unwrap_or_default();
    let failed = known
        .since
        .is_some_and(|since| now >= since.saturating_add(ANNOUNCED_WITHIN));
    known.over = announced || failed || (known.attachment == Some(id) && known.over);
    known.attachment = Some(id);
    Ok(Some(known))
}

/// Follow the member devices across the commit of `committer` at `seq`. One that is both in `adds`
/// and in `removes` was readmitted with a fresh leaf: it is in as it was.
pub(crate) fn members_changed(
    tx: &Tx<'_>,
    space: SpaceId,
    (committer, seq, at): (DeviceId, Seq, Timestamp),
    adds: &[DeviceId],
    removes: &[DeviceCertificate],
    roster: &[DeviceCertificate],
) -> Result<()> {
    let removed = |device: &DeviceId| removes.iter().any(|gone| gone.device == *device);
    for gone in removes.iter().filter(|gone| !adds.contains(&gone.device)) {
        // One surviving device suffices. Choose the same one on every
        // endpoint. Its own admission and departure obligations do not change.
        if let Some(next) = roster
            .iter()
            .filter(|m| m.principal == gone.principal)
            .map(|m| m.device)
            .min()
            && let Some(spoke_on) = speaker(tx, space, gone.device)?
            && speaker(tx, space, next)?.is_none()
        {
            let mut binding = tx
                .get::<Binding>(BOUND, &key(space, next))?
                .unwrap_or(Binding {
                    registration: None,
                    heard_before: ChainState::GENESIS,
                    spoke_on: None,
                    announced: false,
                });
            binding.spoke_on = Some(spoke_on);
            bind(tx, space, next, binding)?;
        }
        tx.delete(BOUND, &key(space, gone.device))?;
        tx.delete(LET_IN, &key(space, gone.device))?;
    }
    for device in adds.iter().filter(|device| !removed(device)) {
        let let_in = LetIn {
            committed: Some((committer, seq)),
            since: Some(at),
            ..LetIn::default()
        };
        tx.put(LET_IN, &key(space, *device), &let_in)?;
    }
    Ok(())
}

/// This device joined `space`, or came back to it: who came and went before, it did not see. How it
/// came in itself it still knows if it was `readmitted`.
pub(crate) fn joined(ctx: &Ctx<'_>, space: SpaceId, readmitted: bool) -> Result<()> {
    let (tx, me) = (ctx.tx, crate::chain::own_slot(ctx, space)?);
    let own = if readmitted {
        tx.get::<LetIn>(LET_IN, &key(space, me))?
    } else {
        None
    };
    tx.delete_prefix(BOUND, space.as_bytes())?;
    tx.delete_prefix(LET_IN, space.as_bytes())?;
    own.map_or(Ok(()), |own| tx.put(LET_IN, &key(space, me), &own))
}

/// This device came into `space` at `at` and was handed how `device` had come in.
pub(crate) fn found(
    tx: &Tx<'_>,
    space: SpaceId,
    device: DeviceId,
    binding: Binding,
    at: Timestamp,
) -> Result<()> {
    bind(tx, space, device, binding)?;
    let mut let_in = tx
        .get::<LetIn>(LET_IN, &key(space, device))?
        .unwrap_or_default();
    let_in.since.get_or_insert(at);
    tx.put(LET_IN, &key(space, device), &let_in)
}

/// Only an approved announcement for this admission can turn absence into evidence of expiry.
pub(crate) fn announced(
    tx: &Tx<'_>,
    space: SpaceId,
    roster: &[DeviceCertificate],
    registration: RegistrationId,
    bridge: PrincipalId,
) -> Result<()> {
    for member in crate::chain::placed(tx, space, roster)?
        .iter()
        .filter(|m| m.principal == bridge)
    {
        if let Some(mut binding) = tx.get::<Binding>(BOUND, &key(space, member.device))?
            && binding.registration == Some(registration)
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
    /// Whether any device spoke during the bridge's current uninterrupted
    /// membership (§17.6), including a device that has since left.
    pub async fn heard_bridge_this_stay(
        &self,
        space: SpaceId,
        bridge: PrincipalId,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let roster = crate::space::shown_roster(ctx, space)?;
            for member in crate::chain::placed(ctx.tx, space, &roster)? {
                if member.principal == bridge && speaker(ctx.tx, space, member.device)?.is_some() {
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
            let me = crate::chain::own_slot(ctx, space)?;
            let roster = crate::space::roster(ctx, space)?;
            for member in crate::chain::placed(ctx.tx, space, &roster)? {
                if member.principal != bridge {
                    continue;
                }
                let mut let_in = ctx
                    .tx
                    .get::<LetIn>(LET_IN, &key(space, member.device))?
                    .unwrap_or_default();
                if let Some(known) = of(ctx.tx, space, member.device, ctx.now)? {
                    let_in.attachment = known.attachment;
                }
                let by_another = let_in.committed.is_some_and(|(by, _)| by != me);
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
        self.run(move |ctx| {
            let device = crate::chain::own_slot(ctx, space)?;
            Ok(of(ctx.tx, space, device, ctx.now)?.and_then(|let_in| let_in.attachment))
        })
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
