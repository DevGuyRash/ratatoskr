//! Session boundaries on the installed sequencer (§4.7, §4.9, §18.4, §19).
use crate::common::{self, Backend, Binding, Client, Db, Env, Identity, Stores};
use crate::support::{Daemon, Process, WAIT};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_proto::{Admitter, AuthorityEvent, BrokerId, CursorRead, RevocationId, RevocationTarget};
use rtk_store::{JournalStore, SequencerLease, SqliteJournalStore};
use rtk_types::{DeviceId, Outcome, Seq, SpaceId};
use std::{net::SocketAddr, path::Path};

pub fn member(daemon: &Daemon, key: SigningKey) -> Identity {
    let identity = daemon.public_bootstrap().identity;
    Identity {
        device: identity.certificate.statement.device,
        principal: identity.credential.statement.principal_id,
        certificate: identity.certificate,
        credential: identity.credential,
        key,
    }
}

pub fn new_key(member: &Identity, device: DeviceId) -> Identity {
    let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let mut certificate = member.certificate.statement.clone();
    certificate.device = device;
    certificate.device_key = key.verifying_key();
    certificate.admitted_by = Admitter::Device(member.device);
    // The same device certifies a changed key. A second device has
    // the original device's signature, but no place in this appointment.
    let signer = if device == member.device {
        &key
    } else {
        &member.key
    };
    Identity {
        device,
        certificate: rtk_proto::Signed::sign(certificate, signer).unwrap(),
        key,
        ..member.clone()
    }
}

async fn refused(env: &Env, addr: SocketAddr, id: &Identity, outcome: Outcome) {
    assert_eq!(
        Client::establish(addr, &env.ca, id, Binding::Exporter)
            .await
            .err(),
        Some(outcome)
    );
}

pub async fn not_admitted(env: &Env, addr: SocketAddr, id: &Identity) {
    refused(env, addr, id, Outcome::NotAdmitted).await;
}

// The standalone broker does not own the principal's authority. Model delivery
// of a committed restriction through its surviving journal, without updating
// the primary. The listening process must perform the replay itself.
async fn deliver(journal: impl JournalStore, event: AuthorityEvent) {
    #[derive(serde::Serialize)]
    struct Record {
        event: AuthorityEvent,
        data: Supplement,
    }
    #[derive(Default, serde::Serialize)]
    struct Supplement {
        card: Option<()>,
        credential: Option<()>,
        delivery: Option<()>,
        burn_proof: Option<()>,
    }
    let scope = event.scope();
    let head = journal.head(scope).await.unwrap();
    let holder = BrokerId::from_bytes([78; 32]);
    let generation = head.generation.next().unwrap();
    journal
        .advance_generation(scope, generation, holder)
        .await
        .unwrap();
    let dedup = event.dedup_key().unwrap();
    let body = rtk_codec::to_vec(&Record {
        event,
        data: Supplement::default(),
    })
    .unwrap();
    journal
        .append_cas(
            scope,
            head.position + 1,
            SequencerLease::new(generation, holder),
            head.hash,
            dedup,
            body,
        )
        .await
        .unwrap();
}

async fn late(
    env: &Env,
    addr: SocketAddr,
    space: SpaceId,
    id: &Identity,
    event: AuthorityEvent,
    reason: Outcome,
) {
    let mut session = Client::connect(addr, &env.ca, id).await;
    let read = CursorRead {
        space,
        after: Seq(0),
        max: 0,
    };
    session
        .call(&read)
        .await
        .open::<rtk_proto::CursorEnd>()
        .unwrap();
    match env.backend {
        Backend::Sqlite => {
            deliver(
                SqliteJournalStore::open(env.path(&Stores::main(env).authority)).unwrap(),
                event,
            )
            .await
        }
        Backend::Postgres => deliver(env.pg_journal(Db::Authority).await, event).await,
    }
    // Trigger the request boundary even when no delivery is pending.
    let request = session.frame(&read);
    let batch = session.batch(vec![request]);
    let _ = session.try_send_raw(batch).await;
    assert_eq!(session.ended(WAIT).await, Some(Some(reason)));
}

pub async fn restart_checks(
    env: &Env,
    server: Process,
    config: &Path,
    addr: SocketAddr,
    space: SpaceId,
    [a, b]: [&Identity; 2],
    outsider: &Identity,
) {
    let other_key = new_key(b, b.device);
    let another_device = new_key(b, DeviceId::from_bytes(common::random16()));
    let untrusted = Identity {
        credential: env
            .org
            .credential(a.principal, rtk_proto::PrincipalKind::Human),
        ..a.clone()
    };
    let denied = async || {
        for id in [outsider, &other_key, &another_device, &untrusted] {
            not_admitted(env, addr, id).await;
        }
    };
    denied().await;
    late(
        env,
        addr,
        space,
        b,
        AuthorityEvent::DeviceRemoval {
            principal: b.principal,
            device: b.device,
        },
        Outcome::NotAdmitted,
    )
    .await;
    late(
        env,
        addr,
        space,
        a,
        AuthorityEvent::Revocation {
            id: RevocationId::from_bytes(common::random16()),
            target: RevocationTarget::Device {
                principal: a.principal,
                device: a.device,
            },
            compromised_since: None,
            at: common::now(),
        },
        Outcome::PolicyDenied,
    )
    .await;
    let restricted = async || {
        not_admitted(env, addr, b).await;
        refused(env, addr, a, Outcome::PolicyDenied).await;
    };
    restricted().await;
    drop(server);
    let (_again, bound, mode) = Process::broker(config, &env.path("captures"), None, false).await;
    assert_eq!(bound, addr);
    assert_eq!(mode, "Serving");
    denied().await;
    restricted().await;
}
