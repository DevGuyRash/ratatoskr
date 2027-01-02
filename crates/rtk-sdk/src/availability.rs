//! The part of a principal's declared availability that only members of a shared space see (PRD
//! §13.1; spec 11 §2.3): introduction preference, coarse quiet hours and dormant capability. The directory
//! carries the wake tier class alone.
//!
//! It is policy its controller declares, never a measured state: a declaration is signed,
//! versioned and changes at most once an hour, and nothing here knows whether an agent runs. A
//! principal whose observation consent (§12.9) denies a space is silent about it there.
use crate::endpoint::{Ctx, Endpoint};
use crate::{Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_env::log::{Step, note};
use rtk_proto::{ControlPayload, Payload, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

pub(crate) const CONTROL: &str = "rtk-sdk.availability";
/// What this device was told to declare.
const CHOICE: &[u8] = b"availability-choice";
/// This principal's own declaration.
const OWN: &[u8] = b"declared-availability";
/// What members of a space declared there, by space and principal.
const DECLARED: &str = "member-availability";
/// How often a declaration may change (§13.1).
const CHANGE: DurationMs = DurationMs::from_hours(1);
/// The most declarations one message carries.
const CARRIED: usize = 256;

/// The quiet hours (§11.2) of a principal as members see them: whole hours of the day in UTC, from
/// the first up to but not including the second, rounded outwards. They may pass midnight; two
/// equal hours are the whole day. Its own clock and what still gets through stay with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursShown {
    pub from: u8,
    pub until: u8,
}
impl QuietHoursShown {
    fn check(self) -> Result<()> {
        if self.from > 23 || self.until > 23 {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }
}
impl From<rtk_types::QuietHours> for QuietHoursShown {
    fn from(hours: rtk_types::QuietHours) -> Self {
        let day = i32::from(rtk_types::QuietHours::DAY);
        let (from, until) = (i32::from(hours.from_minute), i32::from(hours.until_minute));
        let start = (from - i32::from(hours.utc_offset_minutes)).rem_euclid(day);
        let end = start + (until - from).rem_euclid(day);
        let (first, after) = (start / 60, (end + 59) / 60);
        let hour = |hour: i32| u8::try_from(hour % 24).unwrap_or_default();
        Self {
            from: hour(first),
            until: hour(if after - first >= 24 { first } else { after }),
        }
    }
}

/// What this principal declares, wherever its consent lets members see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Availability {
    pub version: u64,
    /// It can be started for a wake: a static capability, not a live state.
    pub dormant_capable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepts_introductions: Option<bool>,
    /// Its quiet hours, where it chose to show them.
    pub quiet_hours: Option<QuietHoursShown>,
    pub declared_at: Timestamp,
}

/// What this device declares, and the quiet hours it declared last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Choice {
    dormant_capable: bool,
    show_quiet_hours: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepts_introductions: Option<bool>,
    shown: Option<QuietHoursShown>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberAvailability {
    /// The space whose members it is for. Its author may withhold it from another (§12.9).
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub declared: Availability,
}
impl Statement for MemberAvailability {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.member-availability", KeyClass::Device)
    }
}

fn at(space: SpaceId, principal: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), principal.as_bytes()].concat()
}

/// Whether this principal's observation consent lets members of `space` see the details.
fn shown_in(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let world = rtk_policy::ConsentWorld {
        space: Some(space),
        shared_space: true,
        ..Default::default()
    };
    Ok(crate::consent::evaluate(ctx, rtk_proto::ConsentAction::Observation, &world)?.is_allow())
}

fn send(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    declarations: &[Signed<MemberAvailability>],
) -> Result<()> {
    if declarations.is_empty() {
        return Ok(());
    }
    let record = crate::space::load(ctx.tx, space)?;
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(&declarations)?,
            }),
        ),
    )?;
    Ok(())
}

/// Declare this principal's availability in a space it just joined.
pub(crate) fn announce(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let Some(declared) = own(ctx)? else {
        return Ok(());
    };
    if !shown_in(ctx, space)? {
        return Ok(());
    }
    let signed = Signed::sign(
        MemberAvailability {
            space,
            principal: ctx.principal()?,
            device: ctx.inner.device,
            declared,
        },
        ctx.inner.keys().signing(),
    )?;
    send(ctx, space, &[signed])
}
fn own(ctx: &Ctx<'_>) -> Result<Option<Availability>> {
    ctx.tx.get(crate::store::kind::SINGLETON, OWN)
}

/// Pass on to somebody just admitted to `space` what its members declared there before.
pub(crate) fn pass_on(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    // A new member has never received these details. Do not republish a withdrawn grant.
    if !crate::consent::usable(ctx)? {
        return Ok(());
    }
    let held: Vec<_> = ctx
        .tx
        .scan::<Signed<MemberAvailability>>(DECLARED, space.as_bytes())?
        .into_iter()
        .map(|(_, declaration)| declaration)
        .collect();
    for batch in held.chunks(CARRIED) {
        send(ctx, space, batch)?;
    }
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Admission,
        "queued availability for new member",
        space,
        batches = held.len().div_ceil(CARRIED)
    );
    Ok(())
}

/// Keep what members declare in `space`. Each declaration is authenticated by the principal's own
/// device, whoever passes it on.
pub(crate) fn receive(ctx: &Ctx<'_>, space: SpaceId, bytes: &[u8]) -> Result<()> {
    let declarations: Vec<Signed<MemberAvailability>> = rtk_codec::from_slice(bytes)?;
    if declarations.len() > CARRIED {
        return Err(Outcome::Malformed.into());
    }
    for declaration in declarations {
        // One that does not hold up is left out; it says nothing about the others.
        if let Err(outcome) = crate::receive::verdict(keep(ctx, space, declaration))? {
            note!(
                Refused,
                Step::Message,
                "a member's availability was not kept",
                space,
                outcome
            );
        }
    }
    Ok(())
}

fn keep(ctx: &Ctx<'_>, space: SpaceId, signed: Signed<MemberAvailability>) -> Result<()> {
    let value = &signed.statement;
    let declared = value.declared;
    if value.space != space {
        return Err(Outcome::TargetMismatch.into());
    }
    if let Some(hours) = declared.quiet_hours {
        hours.check()?;
    }
    let facts = crate::facts::load(ctx.tx, value.principal)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    signed.verify(&crate::evidence::historical_signer_in(
        &facts,
        value.device,
        &signed,
    )?)?;
    let key = at(space, value.principal);
    let held: Option<Signed<MemberAvailability>> = ctx.tx.get(DECLARED, &key)?;
    if let Some(held) = held.map(|held| held.statement.declared) {
        if declared.version <= held.version {
            return Ok(());
        }
        if declared.declared_at.saturating_since(held.declared_at) < CHANGE {
            return Err(Outcome::Overloaded.into());
        }
    }
    // Another device of this principal declared it: the next declaration here continues it.
    if value.principal == ctx.principal()?
        && own(ctx)?.is_none_or(|own| own.version < declared.version)
    {
        ctx.tx.put(crate::store::kind::SINGLETON, OWN, &declared)?;
    }
    ctx.tx.put(DECLARED, &key, &signed)
}

/// Coarse declared hours only. The broker and recipient still enforce their actual limits.
pub(crate) fn quiet_now(ctx: &Ctx<'_>, space: SpaceId, principal: PrincipalId) -> Result<bool> {
    let declared = ctx
        .tx
        .get::<Signed<MemberAvailability>>(DECLARED, &at(space, principal))?;
    let Some(hours) = declared.and_then(|entry| entry.statement.declared.quiet_hours) else {
        return Ok(false);
    };
    let shown = rtk_types::QuietHours {
        from_minute: u16::from(hours.from) * 60,
        until_minute: u16::from(hours.until) * 60,
        utc_offset_minutes: 0,
        ceiling: rtk_types::WakeLevel::None,
    };
    Ok(hours.from == hours.until
        || rtk_wake::quiet_hours_ceiling(Some(&shown), ctx.now) == rtk_types::WakeLevel::None)
}

/// The quiet hours to show under `choice`, as they are set now.
fn shown(ctx: &Ctx<'_>, choice: &Choice) -> Result<Option<QuietHoursShown>> {
    if !choice.show_quiet_hours {
        return Ok(None);
    }
    Ok(crate::quiet_hours::hours(ctx)?.map(Into::into))
}

fn declare(ctx: &mut Ctx<'_>, choice: Choice) -> Result<Availability> {
    let quiet_hours = shown(ctx, &choice)?;
    let choice = Choice {
        shown: quiet_hours,
        ..choice
    };
    ctx.tx.put(crate::store::kind::SINGLETON, CHOICE, &choice)?;
    let mut version = 0;
    if let Some(own) = own(ctx)? {
        if own.dormant_capable == choice.dormant_capable
            && own.accepts_introductions == choice.accepts_introductions
            && own.quiet_hours == quiet_hours
        {
            return Ok(own);
        }
        if ctx.now.saturating_since(own.declared_at) < CHANGE {
            return Err(Outcome::Overloaded.into());
        }
        version = own.version;
    }
    let declared = Availability {
        version: version
            .checked_add(1)
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
        dormant_capable: choice.dormant_capable,
        accepts_introductions: choice.accepts_introductions,
        quiet_hours,
        declared_at: ctx.now,
    };
    ctx.tx.put(crate::store::kind::SINGLETON, OWN, &declared)?;
    for record in crate::space::all(ctx.tx)? {
        if record.is_operational() {
            announce(ctx, record.space)?;
        }
    }
    Ok(declared)
}

/// Follow a change of the quiet hours this device shows. Within an hour of the last declaration
/// it waits for a later call: the hours themselves hold at once (§11.2).
pub(crate) fn refresh(ctx: &mut Ctx<'_>) -> Result<()> {
    let choice: Option<Choice> = ctx.tx.get(crate::store::kind::SINGLETON, CHOICE)?;
    let (Some(choice), Some(own)) = (choice, own(ctx)?) else {
        return Ok(());
    };
    // Another device of this principal may show other hours: only a change here is news.
    if shown(ctx, &choice)? == choice.shown || ctx.now.saturating_since(own.declared_at) < CHANGE {
        return Ok(());
    }
    declare(ctx, choice).map(drop)
}

impl Endpoint {
    /// Declare this principal's availability to the members of the spaces it shares, where its
    /// observation consent lets them see it. Showing its quiet hours is a choice of its own: they
    /// are the ones set with [`set_quiet_hours`](Self::set_quiet_hours), and follow them.
    /// Repeating a declaration changes nothing; a change within the hour is `overloaded`.
    pub async fn declare_availability(
        &self,
        dormant_capable: bool,
        show_quiet_hours: bool,
        accepts_introductions: Option<bool>,
    ) -> Result<Availability> {
        self.run_changed(move |ctx| {
            declare(
                ctx,
                Choice {
                    dormant_capable,
                    show_quiet_hours,
                    accepts_introductions,
                    shown: None,
                },
            )
        })
        .await
    }

    /// Declare the quiet hours again where they changed and the hourly limit held them back.
    pub async fn refresh_availability(&self) -> Result<()> {
        self.run_changed(refresh).await
    }

    /// What the present members of `space` declared there about their availability.
    pub async fn member_availability(&self, space: SpaceId) -> Result<Vec<MemberAvailability>> {
        self.run(move |ctx| {
            let members: std::collections::BTreeSet<_> = crate::space::shown_roster(ctx, space)?
                .into_iter()
                .map(|member| member.principal)
                .collect();
            Ok(ctx
                .tx
                .scan::<Signed<MemberAvailability>>(DECLARED, space.as_bytes())?
                .into_iter()
                .map(|(_, declaration)| declaration.statement)
                .filter(|declaration| members.contains(&declaration.principal))
                .collect())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_hours_are_shown_as_whole_utc_hours_that_cover_them() {
        let shown = |from_minute, until_minute, utc_offset_minutes| {
            let shown = QuietHoursShown::from(rtk_types::QuietHours {
                from_minute,
                until_minute,
                utc_offset_minutes,
                ceiling: rtk_types::WakeLevel::None,
            });
            (shown.from, shown.until)
        };
        assert_eq!(shown(22 * 60, 7 * 60, 0), (22, 7));
        assert_eq!(shown(22 * 60 + 30, 6 * 60 + 15, 0), (22, 7));
        // Half past ten to seven, seven hours behind UTC and five and a half ahead of it.
        assert_eq!(shown(22 * 60 + 30, 7 * 60, -7 * 60), (5, 14));
        assert_eq!(shown(22 * 60 + 30, 7 * 60, 5 * 60 + 30), (17, 2));
        assert_eq!(shown(60, 61, 14 * 60), (11, 12));
        // All but a few minutes of the day covers every hour.
        assert_eq!(shown(10, 5, 0), (0, 0));
        assert_eq!(shown(23 * 60, 22 * 60 + 1, 0), (23, 23));
    }
}
