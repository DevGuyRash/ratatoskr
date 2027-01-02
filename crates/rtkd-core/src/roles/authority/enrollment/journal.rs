//! The principals' identity journals, as the broker beside the authority hands them over (PRD §4.1,
//! §4.6, §4.7, §12.9): what the org declares of each device rests on them, and so does whom KT lists.
//!
//! The authority keeps what it was handed in memory only. After a restart it says that it has read
//! nothing, and the broker begins again.
use super::{
    Authority, AuthorityFailure, AuthorityResponse, FileKeyStore, JournalApplier, JournalStore,
    announcements,
};
use rtk_identity::{IdentityEvent, IdentityRecord, JournaledIdentity};
use rtk_proto::{AuthorityEvent, Signed};
use rtk_sdk::MemberPosture;
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The journals kept at once. One that had to go is handed over again.
const PRINCIPALS: usize = 1024;
/// When a journal nobody wrote in is judged again: a declaration lapses, and a window ends.
const AGAIN: DurationMs = DurationMs::from_hours(1);

/// How long an answer may rest on what the broker handed over, which it does right before.
const JUST_NOW: DurationMs = DurationMs::from_secs(10);

/// What the broker asks about journals.
#[derive(Serialize, Deserialize)]
pub(super) enum JournalStep {
    Transparency(rtk_broker::TransparencyQuery),
    /// The identity events of `principal` after `after` and through `through`, of a journal that ends
    /// at `head`, with their positions and the broker's times.
    Follow {
        principal: PrincipalId,
        after: u64,
        through: u64,
        head: u64,
        entries: Vec<(u64, Timestamp, AuthorityEvent)>,
    },
    /// Whom the authority revoked since this position of its own journal.
    Revoked(u64),
}

/// What the authority says of a principal whose journal it read, for the broker to carry out.
#[derive(Clone, Serialize, Deserialize)]
pub struct JournalNews {
    pub authority: rtk_identity::IdentityAuthorityKeyCertificate,
    pub entry: rtk_kt::KtEntry,
    pub recoveries: Vec<IdentityRecord>,
    pub declarations: Vec<IdentityRecord>,
    pub expelled: Vec<(Signed<rtk_proto::PrincipalCredential>, IdentityRecord)>,
}

#[derive(Default)]
struct Held {
    through: u64,
    /// What bears on the principal's devices and controllers. Its declarations and renewals do not.
    entries: Vec<JournaledIdentity>,
    /// What this authority declared last of each device.
    said: BTreeMap<DeviceId, MemberPosture>,
    judged: Option<Timestamp>,
    revoked: std::collections::BTreeSet<DeviceId>,
    // An external revocation needs redelivery even when the previous reply
    // was lost. Retain the signed reply until the next judgment.
    retry: Option<Box<JournalNews>>,
    /// When the broker last said that this is all of it.
    complete: Option<Timestamp>,
}

/// The journals read since this start.
#[derive(Default)]
pub(in super::super) struct Journals(BTreeMap<PrincipalId, Held>);

impl Journals {
    /// The whole journal of `principal`, where the broker handed over its end just now and what it
    /// says was taken in.
    pub(super) fn read(&self, principal: PrincipalId) -> Option<&[JournaledIdentity]> {
        let held = self.0.get(&principal)?;
        let now = rtk_env::Clock::now(&rtk_env::SystemClock);
        held.complete
            .filter(|at| *at <= now && now.saturating_since(*at) <= JUST_NOW)
            .filter(|_| held.judged.is_some() || held.entries.is_empty())
            .map(|_| held.entries.as_slice())
    }
    /// Something else than its journal changed what is said of `principal`.
    pub(super) fn judge_again(&mut self, principal: PrincipalId) {
        if let Some(held) = self.0.get_mut(&principal) {
            held.judged = None;
        }
    }
}

pub(in super::super) async fn journal<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    journals: &mut Journals,
    step: &[u8],
) -> Result<AuthorityResponse, AuthorityFailure> {
    if service.is_fail_closed() {
        return Err(AuthorityFailure::of(Outcome::TargetUnavailable));
    }
    let step: JournalStep = rtk_codec::from_slice_with_limits(
        step,
        rtk_codec::Limits {
            max_size: super::protocol::MAX_FRAME,
            max_depth: 48,
            max_seq_len: 65_536,
        },
    )
    .map_err(|_| AuthorityFailure::of(Outcome::Malformed))?;
    let (principal, after, through, head, entries) = match step {
        JournalStep::Transparency(query) => {
            use rtk_broker::TransparencyQuery as Query;
            return Ok(match query {
                Query::Lookup(identifier) => {
                    AuthorityResponse::Lookup(Box::new(service.kt_lookup(identifier).await?))
                }
                Query::Checkpoint => {
                    AuthorityResponse::Checkpoint(service.kt_checkpoint().await?.map(Box::new))
                }
                Query::Consistency { size, root } => {
                    let checkpoint = service
                        .kt_checkpoint()
                        .await?
                        .ok_or_else(|| AuthorityFailure::of(Outcome::TargetUnavailable))?;
                    let old = rtk_kt::LogHead {
                        origin: checkpoint.head().origin.clone(),
                        size,
                        root,
                    };
                    AuthorityResponse::Consistency(service.kt_consistency(old).await?)
                }
            });
        }
        JournalStep::Revoked(from) => {
            let (next, principals) = service.revoked_since(from).await?;
            return Ok(AuthorityResponse::RevokedSince { next, principals });
        }
        JournalStep::Follow {
            principal,
            after,
            through,
            head,
            entries,
        } => (principal, after, through, head, entries),
    };
    let record = service.principal(principal).await?;
    if record.revoked {
        journals.0.remove(&principal);
        let news = expelled(service, principal, record).await?;
        return Ok(AuthorityResponse::Followed {
            through: head,
            status: None,
            news: Some(Box::new(news)),
        });
    }
    let journals = &mut journals.0;
    if !journals.contains_key(&principal) && journals.len() >= PRINCIPALS {
        journals.pop_first();
    }
    let held = journals.entry(principal).or_default();
    if after == held.through && through > after {
        held.take(principal, &service.configuration().authority.key, entries);
        held.through = through;
    }
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let due = held.due(now, &record.revoked_devices);
    held.complete = (held.through >= head).then_some(now);
    let news = if held.through < head {
        None
    } else if due {
        let news = judged(service, principal, held, now).await?.map(Box::new);
        held.judged = Some(now);
        held.revoked = record.revoked_devices;
        held.retry = news.as_ref().filter(|n| !n.expelled.is_empty()).cloned();
        news
    } else {
        held.retry.clone()
    };
    Ok(AuthorityResponse::Followed {
        through: held.through,
        status: service.link_status(principal).await?.map(Box::new),
        news,
    })
}

impl Held {
    fn due(&self, now: Timestamp, revoked: &std::collections::BTreeSet<DeviceId>) -> bool {
        self.revoked != *revoked
            || self
                .judged
                .is_none_or(|at| at > now || now.saturating_since(at) >= AGAIN)
    }
    fn take(
        &mut self,
        principal: PrincipalId,
        authority: &rtk_crypto::VerifyingKey,
        entries: Vec<(u64, Timestamp, AuthorityEvent)>,
    ) {
        for (position, sequenced_at, event) in entries {
            // One that no member can read says nothing here either.
            let Ok(Some(event)) = IdentityEvent::from_authority(&event) else {
                continue;
            };
            match &event {
                IdentityEvent::Record(IdentityRecord::Posture {
                    declaration,
                    status,
                    ..
                }) => {
                    if status.is_some()
                        && let Ok(signed) =
                            rtk_codec::from_slice::<Signed<MemberPosture>>(declaration)
                        && signed.statement.principal == principal
                        && signed.verify(authority).is_ok()
                    {
                        self.said.insert(signed.statement.device, signed.statement);
                    }
                }
                IdentityEvent::Record(IdentityRecord::Renewal(_)) => {}
                _ => {
                    self.entries.push(JournaledIdentity {
                        position,
                        sequenced_at,
                        event,
                    });
                    self.judged = None;
                }
            }
        }
    }
}

pub(super) async fn standing<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    principal: PrincipalId,
    entries: &[JournaledIdentity],
) -> Result<Option<rtk_authority::JournalStanding>, AuthorityFailure> {
    let verifier = super::verifier()?;
    Ok(service
        .follow_journal_with(principal, entries, |entries, context, now| {
            rtk_sdk::replay_authority(
                entries,
                &rtk_identity::IdentityContext {
                    verifier: Some(&verifier),
                    ..*context
                },
                now,
            )
            .map_err(|error| rtk_authority::Error::Refused(rtk_types::HasOutcome::outcome(&error)))
        })
        .await?)
}

/// What the whole journal in `held` makes of `principal`.
async fn judged<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    principal: PrincipalId,
    held: &Held,
    now: Timestamp,
) -> Result<Option<JournalNews>, AuthorityFailure> {
    let Some(standing) = standing(service, principal, &held.entries).await? else {
        return Ok(None);
    };
    let authority = service.configuration().authority.clone();
    let mut declarations = Vec::new();
    if let Some(set) = &standing.controllers
        && now < standing.record.enrollment.credential.statement.expiry
    {
        for device in &standing.active {
            if standing.custody.latest(*device).is_none() {
                continue;
            }
            let key = service.active_device(*device).await?;
            let keys = rtk_sdk::DeviceKeys::from_journal(
                standing.record.enrollment.credential.statement.kind,
                key,
                *device,
                set,
                &standing.active,
                &standing.custody,
                &standing.settled,
            );
            let Some(posture) = MemberPosture::issue(
                principal,
                *device,
                &authority,
                set,
                &standing.active,
                &standing.custody,
                Some(&keys),
                held.said.get(device),
                now,
            ) else {
                continue;
            };
            let status = posture
                .controller_status(&standing.custody)
                .map_err(super::super::domain)?;
            let status = service.sign_declaration(principal, status).await?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Admission,
                "certified public controller status",
                principal
            );
            let signed = super::sign_posture(service, posture, keys).await?;
            declarations.push(IdentityRecord::Posture {
                status: Some(Box::new(status)),
                principal,
                declaration: rtk_codec::to_vec(&signed).map_err(super::super::domain)?,
            });
        }
    }
    let mut expelled = Vec::new();
    if !standing.record.revoked_devices.is_empty() {
        // A journaled device removal already carries its own proof. A revocation by
        // the service alone needs a signed decision even when the member is offline.
        let history = service.device_history(principal).await?;
        for &device in standing.record.revoked_devices.difference(&history.removed) {
            expelled.push((
                standing.record.enrollment.credential.clone(),
                service.expulsion_of(principal, Some(device)).await?,
            ));
        }
    }
    Ok(Some(JournalNews {
        authority,
        entry: standing.entry,
        recoveries: announcements(&standing.record),
        declarations,
        expelled,
    }))
}

/// What is left to say of a principal this authority revoked (§4.7).
async fn expelled<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    principal: PrincipalId,
    record: rtk_authority::PrincipalRecord,
) -> Result<JournalNews, AuthorityFailure> {
    let rtk_kt::LookupResult::Found(lookup) = service
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await?
    else {
        return Err(AuthorityFailure::of(Outcome::NotAdmitted));
    };
    Ok(JournalNews {
        authority: service.configuration().authority.clone(),
        entry: lookup.entry,
        recoveries: announcements(&record),
        declarations: Vec::new(),
        expelled: vec![(
            record.enrollment.credential,
            service.expulsion(principal).await?,
        )],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_unchanged_removal_does_not_restart_replay() {
        let first = DeviceId::from_bytes([1; 16]);
        let second = DeviceId::from_bytes([2; 16]);
        let now = Timestamp::from_millis(1);
        let held = Held {
            judged: Some(now),
            revoked: [first].into(),
            ..Held::default()
        };
        assert!(!held.due(now, &[first].into()));
        assert!(held.due(now, &[first, second].into()));
        assert!(held.due(now.saturating_add(AGAIN), &[first].into()));
    }

    /// Exercise the broker's encoded page interface against a real authority.
    #[tokio::test]
    async fn an_incomplete_page_withdraws_readiness_and_a_lost_revocation_is_repeated() {
        use rtk_crypto::KeyStore;
        let dir = tempfile::tempdir().unwrap();
        let runtime = crate::endpoint::EndpointRuntime::open(dir.path())
            .await
            .unwrap();
        let service = crate::identity_authority::open(&runtime, dir.path())
            .await
            .unwrap();
        let principal = runtime.principal();
        let mut journals = Journals::default();
        let follow = async |journals: &mut Journals, after, through, head| {
            let page = rtk_codec::to_vec(&JournalStep::Follow {
                principal,
                after,
                through,
                head,
                entries: vec![],
            })
            .unwrap();
            let AuthorityResponse::Followed { news, .. } =
                journal(&service, journals, &page).await.unwrap()
            else {
                panic!()
            };
            news
        };
        follow(&mut journals, 0, 0, 0).await.unwrap();
        assert!(journals.read(principal).is_some());
        assert!(follow(&mut journals, 0, 1, 2).await.is_none());
        assert!(journals.read(principal).is_none());
        assert!(follow(&mut journals, 1, 2, 2).await.is_none());
        assert!(journals.read(principal).is_some());
        let key = runtime
            .identity_keys()
            .unwrap()
            .signing_key(crate::second_device::CONTROLLER_KEYS[0])
            .unwrap()
            .unwrap();
        let revoke = rtk_authority::Revoke {
            id: rtk_proto::RevocationId::from_bytes([7; 16]),
            target: rtk_proto::RevocationTarget::Device {
                principal,
                device: runtime.device(),
            },
            compromised_since: None,
        };
        let command = crate::identity_authority::command(
            service.configuration().org,
            &key,
            revoke,
            runtime.endpoint().now(),
        )
        .unwrap();
        service.revoke(command).await.unwrap();
        let lost = follow(&mut journals, 2, 2, 2).await.unwrap();
        assert_eq!(lost.expelled.len(), 1);
        let retry = follow(&mut journals, 2, 2, 2).await.unwrap();
        assert_eq!(retry.expelled, lost.expelled);
    }
}
