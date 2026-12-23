//! The part of a principal's declared availability that only members of a shared space see (PRD
//! §13.1; spec 11 §2.3): coarse quiet hours and whether it is dormant-capable. The directory
//! carries the wake tier class alone.
//!
//! It is policy its controller declares, never a measured state: a declaration is signed,
//! versioned and changes at most once an hour, and nothing here knows whether an agent runs. A
//! principal whose observation consent (§12.9) denies a space is silent about it there.
use crate::endpoint::{Ctx, Endpoint};
use crate::{Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{ControlPayload, Payload, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

pub(crate) const CONTROL: &str = "rtk-sdk.availability";
/// This principal's own declaration.
const OWN: &[u8] = b"declared-availability";
/// What members of a space declared there, by space and principal.
const DECLARED: &str = "member-availability";
/// How often a declaration may change (§13.1).
const CHANGE: DurationMs = DurationMs::from_hours(1);
/// The most declarations one message carries.
const CARRIED: usize = 256;

/// Whole hours of the day, UTC, from the first up to but not including the second. They may
/// pass midnight.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHours {
    pub from: u8,
    pub until: u8,
}
impl QuietHours {
    fn check(self) -> Result<()> {
        if self.from > 23 || self.until > 23 || self.from == self.until {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberAvailability {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub version: u64,
    /// It can be started for a wake: a static capability, not a live state.
    pub dormant_capable: bool,
    pub quiet_hours: Option<QuietHours>,
    pub declared_at: Timestamp,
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
    let (manifest, policy) = crate::ops::consent_config(ctx.tx)?;
    let world = rtk_policy::ConsentWorld {
        space: Some(space),
        shared_space: true,
        ..Default::default()
    };
    Ok(matches!(
        rtk_policy::evaluate_private_consent(
            ctx.now,
            manifest.as_ref(),
            rtk_proto::ConsentAction::Observation,
            &world,
            ctx.identity()?.credential.statement.kind,
            policy.as_ref(),
        ),
        rtk_policy::ConsentResult::Allow { .. }
    ))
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
    let own: Option<Signed<MemberAvailability>> = ctx.tx.get(crate::store::kind::SINGLETON, OWN)?;
    match own {
        Some(own) if shown_in(ctx, space)? => send(ctx, space, &[own]),
        _ => Ok(()),
    }
}

/// Pass on to somebody just admitted to `space` what its members declared there before.
pub(crate) fn pass_on(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut held: Vec<_> = ctx
        .tx
        .scan::<Signed<MemberAvailability>>(DECLARED, space.as_bytes())?
        .into_iter()
        .map(|(_, declaration)| declaration)
        .collect();
    held.truncate(CARRIED);
    send(ctx, space, &held)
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
            tracing::debug!(target: "rtk_sdk", %outcome, "a member's availability was not kept");
        }
    }
    Ok(())
}

fn keep(ctx: &Ctx<'_>, space: SpaceId, signed: Signed<MemberAvailability>) -> Result<()> {
    let value = &signed.statement;
    if let Some(hours) = value.quiet_hours {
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
    if let Some(held) = held.map(|held| held.statement) {
        if value.version <= held.version {
            return Ok(());
        }
        if value.declared_at.saturating_since(held.declared_at) < CHANGE {
            return Err(Outcome::Overloaded.into());
        }
    }
    // Another device of this principal declared it: the next declaration here continues it.
    if value.principal == ctx.principal()? {
        let own: Option<Signed<MemberAvailability>> =
            ctx.tx.get(crate::store::kind::SINGLETON, OWN)?;
        if own.is_none_or(|own| own.statement.version < value.version) {
            ctx.tx.put(crate::store::kind::SINGLETON, OWN, &signed)?;
        }
    }
    ctx.tx.put(DECLARED, &key, &signed)
}

impl Endpoint {
    /// Declare this principal's availability to the members of the spaces it shares, where its
    /// observation consent lets them see it. Repeating it changes nothing; a change within the
    /// hour is `overloaded`.
    pub async fn declare_availability(
        &self,
        dormant_capable: bool,
        quiet_hours: Option<QuietHours>,
    ) -> Result<MemberAvailability> {
        self.run_changed(move |ctx| {
            if let Some(hours) = quiet_hours {
                hours.check()?;
            }
            let own: Option<Signed<MemberAvailability>> =
                ctx.tx.get(crate::store::kind::SINGLETON, OWN)?;
            let mut version = 0;
            if let Some(own) = own.map(|own| own.statement) {
                if own.dormant_capable == dormant_capable && own.quiet_hours == quiet_hours {
                    return Ok(own);
                }
                if ctx.now.saturating_since(own.declared_at) < CHANGE {
                    return Err(Outcome::Overloaded.into());
                }
                version = own.version;
            }
            let signed = Signed::sign(
                MemberAvailability {
                    principal: ctx.principal()?,
                    device: ctx.inner.device,
                    version: version
                        .checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
                    dormant_capable,
                    quiet_hours,
                    declared_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?;
            ctx.tx.put(crate::store::kind::SINGLETON, OWN, &signed)?;
            for record in crate::space::all(ctx.tx)? {
                if record.is_operational() {
                    announce(ctx, record.space)?;
                }
            }
            Ok(signed.statement)
        })
        .await
    }

    /// What the present members of `space` declared there about their availability.
    pub async fn member_availability(&self, space: SpaceId) -> Result<Vec<MemberAvailability>> {
        self.run(move |ctx| {
            let members: std::collections::BTreeSet<_> = crate::space::roster(ctx, space)?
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
