//! Who hears that a space stopped here because evidence conflicts (PRD §7.7).
//!
//! The person at this installation sees it in the daemon's status. The space's owners get one
//! message in their direct conversation with this principal, because nothing goes out in the space
//! itself. The operator of the organization gets one signed notice, which the daemon carries to it.
//! Each hears once of a finding. A finding is told again only when other evidence takes its place,
//! or the space stops anew after it was settled.
use crate::endpoint::{Ctx, Endpoint};
use crate::store::{Tx, kind};
use crate::{Compose, DirectSpace, IntroductionStatus, Result, SdkError, SpaceState, space};
use rtk_env::log::{Step, note};
use rtk_mls::MembershipLock;
use rtk_proto::{Payload, Signed, Statement, TextPayload};
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// Who was told of which finding: by space, evidence and principal, or by space and evidence alone
/// for the operator.
const TOLD: &str = "contradiction-told";
/// What members' devices reported to this operator, by principal, space and evidence.
const REPORTED: &str = "contradiction-reported";
/// How long a report stays with the operator, and how long a device tries to deliver one.
const KEPT: DurationMs = DurationMs::from_days(30);
/// The most reports an operator keeps of one principal, so that nobody can fill its store.
const PER_PRINCIPAL: usize = 32;

/// A space that stopped on this device and that its person has not dealt with yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoppedSpace {
    pub space: SpaceId,
    pub name: String,
    /// The kind of evidence, as [`crate::Fork::kind`] names it.
    pub kind: String,
    pub evidence: [u8; 32],
    /// When this device found it.
    pub found_at: Timestamp,
}

/// What a device tells the operator of its organization. It says where and what kind of evidence, and
/// nothing of what the space holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContradictionNotice {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub space: SpaceId,
    pub kind: String,
    pub evidence: [u8; 32],
    pub found_at: Timestamp,
}
impl Statement for ContradictionNotice {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.sdk.contradiction-notice/1",
            rtk_crypto::KeyClass::Device,
        )
    }
}

fn told_key(space: SpaceId, evidence: [u8; 32], to: Option<PrincipalId>) -> Vec<u8> {
    let mut key = [space.as_bytes().as_slice(), &evidence].concat();
    if let Some(to) = to {
        key.extend_from_slice(to.as_bytes());
    }
    key
}

/// Nothing is left of what stopped `space`: the next finding there is a new one.
pub(crate) fn settled(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete_prefix(TOLD, space.as_bytes())
}

fn stopped(ctx: &mut Ctx<'_>) -> Result<Vec<StoppedSpace>> {
    let mut found = Vec::new();
    for record in space::all(ctx.tx)? {
        if record.state != SpaceState::Contradicted {
            continue;
        }
        let Some(fork) = crate::contradiction::fork(ctx, record.space)? else {
            continue;
        };
        // It missed a change and gets it by itself: nothing it holds conflicts.
        if fork.kind == crate::missed::BEHIND && fork.response.is_none() {
            continue;
        }
        let since = ctx
            .tx
            .scan::<String>(kind::CONTRADICTION, record.space.as_bytes())?
            .first()
            .and_then(|(key, _)| key.last_chunk::<8>())
            .map_or(ctx.now, |at| {
                Timestamp::from_millis(u64::from_be_bytes(*at))
            });
        found.push(StoppedSpace {
            space: record.space,
            name: record.shown_name(),
            kind: fork.kind,
            evidence: fork.evidence,
            found_at: since,
        });
    }
    Ok(found)
}

fn message(of: &StoppedSpace) -> String {
    format!(
        "The space {} ({}) stopped on my device, because evidence there conflicts ({}). Nothing goes out in it from here. Run `rtk space recovery {}` to see what your device knows and how the members can go on.",
        of.name, of.space, of.kind, of.space
    )
}

impl Endpoint {
    /// The spaces that stopped here for conflicting evidence, except those whose human acknowledged
    /// it or whose members went on in a new one.
    pub async fn stopped_spaces(&self) -> Result<Vec<StoppedSpace>> {
        self.run(|ctx| {
            let went_on: std::collections::BTreeSet<_> = space::all(ctx.tx)?
                .into_iter()
                .filter_map(|record| Some(record.policy.recovery?.source))
                .collect();
            let mut open = stopped(ctx)?;
            open.retain(|of| !went_on.contains(&of.space));
            let mut unseen = Vec::new();
            for of in open {
                if !crate::contradiction::acknowledged(ctx.tx, of.space, of.evidence)? {
                    unseen.push(of);
                }
            }
            Ok(unseen)
        })
        .await
    }

    /// Tell the owners of every stopped space who did not hear of it from this principal: in the
    /// direct conversation with them, or in the introduction that opens one. `direct` is the signed
    /// template for that. In a conversation of two there is nobody else to tell.
    pub async fn tell_owners_of_contradictions(
        &self,
        direct: rtk_policy::TemplateDocument,
    ) -> Result<()> {
        let owed = self
            .run(|ctx| {
                let me = ctx.principal()?;
                let mut owed = Vec::new();
                for of in stopped(ctx)? {
                    let record = space::load(ctx.tx, of.space)?;
                    if matches!(record.group.membership, MembershipLock::Pair(..)) {
                        continue;
                    }
                    let owners = match crate::ops::owner_role(ctx, &record) {
                        Ok(owners) => owners,
                        // No owner is left in it.
                        Err(SdkError::Outcome(Outcome::UnregisteredTarget)) => continue,
                        Err(error) => return Err(error),
                    };
                    for owner in owners.into_iter().filter(|owner| *owner != me) {
                        if !ctx
                            .tx
                            .exists(TOLD, &told_key(of.space, of.evidence, Some(owner)))?
                        {
                            owed.push((of.clone(), owner));
                        }
                    }
                }
                Ok(owed)
            })
            .await?;
        let mut last = Ok(());
        for (of, owner) in owed {
            // What keeps one from hearing, such as a block, keeps no other.
            if let Err(error) = self.tell_owner(&of, owner, direct.clone()).await {
                note!(
                    Warn,
                    Step::Message,
                    "an owner was not told of a stopped space; tried again next pass",
                    space = of.space,
                    owner,
                    outcome = error.outcome()
                );
                last = Err(error);
            }
        }
        last
    }

    async fn tell_owner(
        &self,
        of: &StoppedSpace,
        owner: PrincipalId,
        direct: rtk_policy::TemplateDocument,
    ) -> Result<()> {
        let told = told_key(of.space, of.evidence, Some(owner));
        let text = message(of);
        if let Some(space) = self.direct_space(owner).await? {
            return self
                .run_changed(move |ctx| {
                    if ctx.tx.exists(TOLD, &told)? {
                        return Ok(());
                    }
                    let thread = space::load(ctx.tx, space)?.main_thread;
                    let text = Payload::Text(TextPayload {
                        text,
                        supersedes: None,
                    });
                    crate::outbox::queue(ctx, Compose::new(space, thread, text))?;
                    ctx.tx.put(TOLD, &told, &())
                })
                .await;
        }
        // A conversation that is about to open takes the message once it is there.
        let opening =
            self.incoming_direct(owner).await?.is_some()
                || self.sent_introductions().await?.iter().any(|sent| {
                    sent.recipient == owner && sent.status == IntroductionStatus::Pending
                });
        if opening {
            return Ok(());
        }
        if let DirectSpace::Proposed { invitation, .. } =
            self.open_direct(direct, owner, true, Some(text)).await?
        {
            self.introduce(*invitation).await?;
            self.run_changed(move |ctx| ctx.tx.put(TOLD, &told, &()))
                .await?;
        }
        Ok(())
    }

    /// What this device still has to tell the operator of its organization.
    pub async fn owed_contradiction_notices(&self) -> Result<Vec<Signed<ContradictionNotice>>> {
        self.run(|ctx| {
            let principal = ctx.principal()?;
            let mut owed = Vec::new();
            for of in stopped(ctx)? {
                if ctx
                    .tx
                    .exists(TOLD, &told_key(of.space, of.evidence, None))?
                    || of.found_at.saturating_add(KEPT) < ctx.now
                {
                    continue;
                }
                owed.push(Signed::sign(
                    ContradictionNotice {
                        principal,
                        device: ctx.inner.device,
                        space: of.space,
                        kind: of.kind,
                        evidence: of.evidence,
                        found_at: of.found_at,
                    },
                    ctx.inner.keys().signing(),
                )?);
            }
            Ok(owed)
        })
        .await
    }

    /// The operator has `notice`.
    pub async fn contradiction_notice_taken(&self, notice: &ContradictionNotice) -> Result<()> {
        let told = told_key(notice.space, notice.evidence, None);
        self.run_changed(move |ctx| ctx.tx.put(TOLD, &told, &()))
            .await
    }

    /// At the organization's identity authority: keep what the device of a member reported. The same
    /// finding of one principal counts once.
    pub async fn take_contradiction_notice(
        &self,
        notice: Signed<ContradictionNotice>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let said = &notice.statement;
            // It is shown on a terminal.
            if said.kind.is_empty()
                || said.kind.len() > 64
                || !said
                    .kind
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(Outcome::Malformed.into());
            }
            let key = crate::facts::device_key(
                ctx.tx,
                ctx.now,
                &ctx.inner.trust,
                said.principal,
                said.device,
            )?;
            notice
                .verify(&key)
                .map_err(|_| SdkError::Outcome(Outcome::NotAdmitted))?;
            let of = said.principal;
            let at = [
                of.as_bytes().as_slice(),
                said.space.as_bytes(),
                &said.evidence,
            ]
            .concat();
            if ctx.tx.exists(REPORTED, &at)? {
                return Ok(());
            }
            let held = ctx
                .tx
                .scan::<(ContradictionNotice, Timestamp)>(REPORTED, of.as_bytes())?;
            let mut kept = held.len();
            for (key, (_, taken)) in held {
                if taken.saturating_add(KEPT) < ctx.now {
                    ctx.tx.delete(REPORTED, &key)?;
                    kept -= 1;
                }
            }
            if kept >= PER_PRINCIPAL {
                return Err(Outcome::Overloaded.into());
            }
            ctx.tx.put(REPORTED, &at, &(said, ctx.now))
        })
        .await
    }

    /// What members' devices reported to this operator within the last 30 days.
    pub async fn contradiction_notices(&self) -> Result<Vec<ContradictionNotice>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .scan::<(ContradictionNotice, Timestamp)>(REPORTED, &[])?
                .into_iter()
                .filter(|(_, (_, taken))| ctx.now <= taken.saturating_add(KEPT))
                .map(|(_, (notice, _))| notice)
                .collect())
        })
        .await
    }
}
