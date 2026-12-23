//! A device whose credential lapsed while it was off comes back with it once its org's authority has
//! renewed it in the log (PRD §4.1, §4.7), for the time it needs to read the renewal. Nobody else
//! gets in that way.

mod common;

use common::*;
use rtk_broker::wire::{AuthorityAck, KtPublication, KtPublish, KtPublished, RevokeSubmit};
use rtk_proto::{RevocationId, RevocationTarget};
use rtk_types::{ClientClass, DurationMs, Outcome, Timestamp};

on_both! {
    a_lapsed_credential_opens_a_short_session_once_the_log_has_its_renewal => lapsed;
}

/// `id` with a credential of its org that ran out a minute ago.
fn long_away(org: &Org, id: Identity) -> Identity {
    let ended = Timestamp::from_millis(now().as_millis() - 60_000);
    Identity {
        credential: org.credential_between(id.principal, Timestamp::UNIX_EPOCH, ended),
        ..id
    }
}

async fn enter(broker: &TestBroker, env: &Env, id: &Identity) -> Result<Client, Outcome> {
    Client::establish(broker.addr, &env.ca, id, Binding::Exporter).await
}

async fn renew(client: &mut Client, env: &Env, id: &Identity) {
    let expiry = now().saturating_add(DurationMs::from_days(30));
    let renewed = env
        .org
        .credential_between(id.principal, Timestamp::UNIX_EPOCH, expiry);
    let publication = env.org.sign_kt(KtPublication {
        org: env.org.id,
        entry: kt_entry_of(id.principal, &renewed, &[&id.certificate]),
        previous: None,
        journal: 0,
        issued_at: now(),
    });
    open_or_refusal::<KtPublished>(&client.call(&KtPublish { publication }).await).unwrap();
}

async fn lapsed(env: Env) {
    let broker = env.start(Start::default()).await;
    let mut authority = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let away = long_away(&env.org, env.org.identity());
    assert_eq!(
        enter(&broker, &env, &away).await.err(),
        Some(Outcome::NotAdmitted)
    );

    renew(&mut authority, &env, &away).await;
    let mut back = enter(&broker, &env, &away).await.ok().unwrap();
    assert!(back.expires <= now().saturating_add(DurationMs::from_mins(10)));

    // A device the renewed entry does not list was removed, or never admitted.
    let removed = env.org.device_of_class(away.principal, ClientClass::Native);
    assert!(
        enter(&broker, &env, &long_away(&env.org, removed))
            .await
            .is_err()
    );
    // Another org's authority says nothing about this principal.
    let forged = Identity {
        credential: long_away(&Org::new(false), away.clone()).credential,
        ..away.clone()
    };
    assert!(enter(&broker, &env, &forged).await.is_err());

    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Principal(away.principal),
        compromised_since: None,
        requested_at: now(),
    };
    open_or_refusal::<AuthorityAck>(&back.call(&revoke).await).unwrap();
    assert!(enter(&broker, &env, &away).await.is_err());
    authority.close().await;
    broker.stop().await;
}
