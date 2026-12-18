//! §19 and §21.2. Replay acknowledged log prefixes and lease handoffs under controlled scheduling.
use super::*;
use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease, SqlitePrimaryStore, StateTable};
use rtk_store_pg::{Durability, Topology};

async fn append(
    db: &SqlitePrimaryStore,
    lease: SequencerLease,
    n: u8,
    register: bool,
) -> Result<Seq, Error> {
    let key = DedupKey([n; 32]);
    let mut tx = db.sequenced(space(), lease).await?;
    let seq = tx.append_ciphertext(key, vec![n]).await?.seq;
    if register {
        tx.put(StateTable::Registers, key, vec![n, 1]).await?;
    }
    tx.commit().await?;
    Ok(seq)
}

pub(super) async fn storage(results: &mut Results) -> Result<(), Error> {
    let old = SequencerLease::new(Generation(1), BrokerId([1; 32]));
    let next = SequencerLease::new(Generation(2), BrokerId([2; 32]));
    // PG internals are outside §15.4. The injected I/O result is the standby's
    // flushed prefix when the primary dies. Only replicated writes can get a sync ack.
    for synchronous in [true, false] {
        let topology = Topology {
            server_major: 18,
            synchronous_commit: "on".into(),
            synchronous_standby_names: if synchronous {
                "ANY 1 (s1,s2)".into()
            } else {
                String::new()
            },
        };
        let mode = topology.durability();
        let mut contract = crate::trace::Contract::rehearsal(EffectClass::E1, E3Stance::AtMostOnce);
        contract.synchronous_durability = mode == Durability::SynchronousQuorum;
        let e1 = contract.classification().is_ok();
        let dir = tempfile::tempdir().map_err(|_| Error::Worker)?;
        let path = dir.path().join("primary.db");
        let replica = dir.path().join("standby.db");
        let primary = SqlitePrimaryStore::open(&path)?;
        primary
            .advance_generation(space(), old.generation, old.holder)
            .await?;
        let mut acknowledged = Vec::new();
        for n in 1..=16 {
            acknowledged.push(append(&primary, old, n, e1).await?);
        }
        rusqlite::Connection::open(&path)
            .and_then(|db| db.backup("main", &replica, None::<fn(rusqlite::backup::Progress)>))
            .map_err(|_| Error::Worker)?;
        // Lose the replication channel before commit 17. Model PG's waiting
        // COMMIT by dropping the pending transaction at the crash boundary.
        let mut pending = primary.sequenced(space(), old).await?;
        let last = pending
            .append_ciphertext(DedupKey([17; 32]), vec![17])
            .await?;
        if mode == Durability::AsyncOnly {
            pending.commit().await?;
            acknowledged.push(last.seq);
        } else {
            drop(pending);
        }
        drop(primary);
        let standby = SqlitePrimaryStore::open(&replica)?;
        standby
            .advance_generation(space(), next.generation, next.holder)
            .await?;
        let log = standby.read_space_from(space(), Seq(1), 32).await?;
        let mut preserved = log.len() == 16;
        for n in 1..=16u8 {
            let key = DedupKey([n; 32]);
            preserved &= log.get(usize::from(n - 1)).is_some_and(|item| {
                item.seq == Seq(n.into()) && item.ciphertext == [n] && item.dedup_key == key
            }) && standby.read_register(space(), key).await?
                == synchronous.then_some(vec![n, 1]);
        }
        let checks = results.entry("H-REST-6").or_default();
        if synchronous {
            checks.push(check(
                "synchronous promotion preserves every acknowledged message and E1 register",
                e1 && preserved && acknowledged.iter().copied().eq(log.iter().map(|i| i.seq)),
            ));
        } else {
            checks.push(check(
                "asynchronous loss is labeled and cannot claim E1",
                !e1 && preserved
                    && acknowledged.last() == Some(&Seq(17))
                    && !log.iter().any(|item| item.seq == last.seq)
                    && mode.label() == "acknowledged writes may be lost on failover",
            ));
        }
    }
    let dir = tempfile::tempdir().map_err(|_| Error::Worker)?;
    let path = dir.path().join("lease.db");
    let a = SqlitePrimaryStore::open(&path)?;
    let b = SqlitePrimaryStore::open(&path)?;
    a.advance_generation(space(), old.generation, old.holder)
        .await?;
    let mut stable = true;
    for n in 1..=16u8 {
        let (first, second) = if n % 2 == 0 { (&a, &b) } else { (&b, &a) };
        stable &= append(first, old, n, false).await? == Seq(n.into())
            && append(second, old, n, false).await? == Seq(n.into());
    }
    b.advance_generation(space(), next.generation, next.holder)
        .await?;
    let mut fenced = true;
    for n in 17..=24 {
        fenced &= refused(append(&a, old, n, false).await, Outcome::Fenced);
        stable &= append(&b, next, n, false).await? == Seq(n.into());
    }
    let log = a.read_space_from(space(), Seq(1), 32).await?;
    results.insert(
        "H-REST-7",
        vec![
            check("deposed writer is fenced on every new write", fenced),
            check(
                "same-lease writers serialize one row per key across generations",
                stable
                    && log.len() == 24
                    && log.iter().zip(1u8..).all(|(r, n)| {
                        r.seq == Seq(n.into())
                            && r.dedup_key == DedupKey([n; 32])
                            && r.generation
                                == if n <= 16 {
                                    old.generation
                                } else {
                                    next.generation
                                }
                    }),
            ),
        ],
    );
    Ok(())
}

pub(super) fn restore_authority(
    results: &mut Results,
    now: Timestamp,
    change: rtk_proto::SignedControllerStatement,
) -> Result<rtk_proto::SignedControllerStatement, Error> {
    use crate::store::{CommitFault, SqliteHarnessStore};
    use rtk_proto::{
        AuthorityEvent as Event, LinkEnd, RegistrationKind, RevocationId, RevocationTarget, Scope,
    };
    use rtk_store::{JournalKind, RestoreDecision};
    let checks = results.entry("H-REST-1").or_default();
    let scope = Scope::Space(space());
    let lease = SequencerLease::new(Generation(1), BrokerId([4; 32]));
    let replay = |events: &[Event], checks: &mut super::Checks| -> Result<Vec<Event>, Error> {
        let mut db = SqliteHarnessStore::new(events[0].scope(), scope, lease, d(1))?;
        let backup = db.backup()?;
        for e in events {
            db.commit_authority(lease, e, CommitFault::None)?;
        }
        let kind = JournalKind::Authority;
        let intact = db.journal(kind).clone();
        db.load_backup(&backup)?;
        let input = db.restore_input(Some(intact.head), None, now)?;
        let mut missing = intact.clone();
        missing.available = false;
        db.set_journal(kind, missing)?;
        checks.push(check(
            "lost authority journal refuses service after rollback",
            matches!(db.restart(&input)?, RestoreDecision::FailClosed { .. })
                && !db.serving()
                && db.applied(kind)?.is_empty(),
        ));
        db.set_journal(kind, intact)?;
        let restored = db.restart(&input)?;
        let applied = db
            .applied(kind)?
            .into_iter()
            .map(|entry| Event::from_body(entry.body()))
            .collect::<Result<Vec<_>, _>>()?;
        checks.push(check(
            "intact journal restores every authority decision before serving",
            restored == RestoreDecision::Serve && db.serving() && applied == events,
        ));
        Ok(applied)
    };
    let mut events = vec![
        Event::LinkEnded {
            space: space(),
            link: rtk_types::LinkId::from_bytes([3; 16]),
            end: LinkEnd::Revoked,
        },
        Event::Revocation {
            id: RevocationId([4; 16]),
            target: RevocationTarget::Secret {
                space: space(),
                handle: rtk_types::SecretHandleId::from_bytes([4; 16]),
            },
            compromised_since: None,
            at: now,
        },
    ];
    for (n, kind) in [
        (5, RegistrationKind::Webhook),
        (6, RegistrationKind::Bridge),
    ] {
        events.push(Event::RegistrationRemoved {
            space: space(),
            registration: rtk_types::RegistrationId::from_bytes([n; 16]),
            kind,
        });
    }
    let applied = replay(&events, checks)?;
    for (name, expected) in [
        "link revocation",
        "secret revocation",
        "webhook removal",
        "bridge detachment",
    ]
    .into_iter()
    .zip(&events)
    {
        checks.push(check(name, applied.contains(expected)));
    }
    match replay(&[Event::ControllerSetChange(change)], checks)?.pop() {
        Some(Event::ControllerSetChange(change)) => Ok(change),
        _ => Err(Error::Malformed),
    }
}
