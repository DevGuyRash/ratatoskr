//! The principal identity journal and identity-authority KT publication (§4.1, §4.6, §7.6,
//! §12.9, §19): identity events are journaled for the principal's own devices with the
//! sequencer's time, read back only by them, and a principal's KT entry is replaced only by its
//! org's identity authority naming the entry it replaces.

mod common;

use common::*;
use rtk_broker::wire::{
    IdentityLog, IdentityLogRead, IdentityReceipt, IdentitySubmit, KtCurrent, KtPublication,
    KtPublish, KtPublished, KtRead, kt_entry_digest,
};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_proto::{
    AuthorityEvent, ControllerSetChange, ControllerStatement, ControllerStatementBody, Signed,
    SignedControllerStatement,
};
use rtk_types::{DurationMs, Outcome};

on_both! {
    identity_events_are_journaled_at_the_sequencers_time_for_the_principals_devices => identity_journal;
    kt_publications_need_the_org_authority_and_the_entry_they_replace => kt_publications;
}

fn statement(principal: rtk_types::PrincipalId, body: ControllerStatementBody) -> AuthorityEvent {
    let statement = SignedControllerStatement {
        statement: ControllerStatement {
            principal,
            body,
            signed_at: now(),
        },
        signatures: Vec::new(),
    };
    if matches!(
        statement.statement.body,
        ControllerStatementBody::Veto { .. }
    ) {
        AuthorityEvent::ControllerVeto(statement)
    } else {
        AuthorityEvent::ControllerSetChange(statement)
    }
}

async fn identity_journal(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let phone = env.org.device_of(alice.principal);
    let mallory = env.org.identity();
    let mut laptop = Client::connect(broker.addr, &env.ca, &alice).await;
    let mut phone = Client::connect(broker.addr, &env.ca, &phone).await;
    let mut mallory = Client::connect(broker.addr, &env.ca, &mallory).await;
    let change = statement(
        alice.principal,
        ControllerStatementBody::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::SetThresholds {
                use_threshold: 1,
                change_threshold: 2,
            },
            proposed_at: now(),
        },
    );
    let submit = IdentitySubmit {
        event: change.clone(),
    };
    // Only the principal's own devices journal its identity events.
    assert_eq!(refused(&mallory.call(&submit).await), Outcome::PolicyDenied);
    // A veto carried as a change, or a change carried as a veto, is not an identity event.
    let AuthorityEvent::ControllerSetChange(inner) = &change else {
        unreachable!()
    };
    assert_eq!(
        refused(
            &laptop
                .call(&IdentitySubmit {
                    event: AuthorityEvent::ControllerVeto(inner.clone()),
                })
                .await
        ),
        Outcome::Malformed
    );
    let before = now();
    let receipt: IdentityReceipt = open_or_refusal(&laptop.call(&submit).await).unwrap();
    let sequenced = receipt.receipt.verify(&broker.key).unwrap().clone();
    assert_eq!(sequenced.principal, alice.principal);
    assert_eq!(sequenced.event, change.dedup_key().unwrap().0);
    assert!(sequenced.sequenced_at >= before && sequenced.sequenced_at <= now());
    // A retry is the same event: its first position and time, never a fresh window.
    let retried: IdentityReceipt = open_or_refusal(&phone.call(&submit).await).unwrap();
    assert_eq!(retried.receipt.statement, sequenced);

    let veto = statement(
        alice.principal,
        ControllerStatementBody::Veto { change: [9; 32] },
    );
    let vetoed: IdentityReceipt = open_or_refusal(
        &phone
            .call(&IdentitySubmit {
                event: veto.clone(),
            })
            .await,
    )
    .unwrap();
    assert!(vetoed.receipt.statement.position > sequenced.position);

    // Every device of the principal reads the journal back, with a receipt for each event.
    let log: IdentityLog = open_or_refusal(
        &phone
            .call(&IdentityLogRead {
                principal: alice.principal,
                after: 0,
            })
            .await,
    )
    .unwrap();
    assert_eq!(log.entries.len(), 2);
    assert_eq!(log.entries[0].event, change);
    assert_eq!(log.entries[0].receipt.statement, sequenced);
    assert_eq!(log.entries[1].event, veto);
    log.entries[1].receipt.verify(&broker.key).unwrap();
    let rest: IdentityLog = open_or_refusal(
        &laptop
            .call(&IdentityLogRead {
                principal: alice.principal,
                after: log.through,
            })
            .await,
    )
    .unwrap();
    assert!(rest.entries.is_empty());
    assert_eq!(rest.through, log.through);
    // Nobody else reads it.
    assert_eq!(
        refused(
            &mallory
                .call(&IdentityLogRead {
                    principal: alice.principal,
                    after: 0,
                })
                .await
        ),
        Outcome::NotFound
    );
    broker.stop().await;
}

async fn kt_publications(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let read = KtRead {
        principal: alice.principal,
    };
    let empty: KtCurrent = open_or_refusal(&client.call(&read).await).unwrap();
    assert_eq!(empty.entry, None);
    let entry = kt_entry_of(alice.principal, &alice.credential, &[&alice.certificate]);
    let publication = |entry: &rtk_kt::KtEntry, previous, issued_at| KtPublication {
        org: env.org.id,
        entry: entry.clone(),
        previous,
        issued_at,
    };
    // Signed by a key the org root does not certify: refused.
    let stranger = SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority);
    assert_eq!(
        refused(
            &client
                .call(&KtPublish {
                    publication: Signed::sign(publication(&entry, None, now()), &stranger).unwrap(),
                })
                .await
        ),
        Outcome::SignatureInvalid
    );
    // Issued in the future beyond the replay window: refused.
    assert_eq!(
        refused(
            &client
                .call(&KtPublish {
                    publication: env.org.sign_kt(publication(
                        &entry,
                        None,
                        now().saturating_add(DurationMs::from_hours(1)),
                    )),
                })
                .await
        ),
        Outcome::PolicyInputStale
    );
    let first: KtPublished = open_or_refusal(
        &client
            .call(&KtPublish {
                publication: env.org.sign_kt(publication(&entry, None, now())),
            })
            .await,
    )
    .unwrap();
    assert_eq!(first.entry, kt_entry_digest(&entry).unwrap());
    let current: KtCurrent = open_or_refusal(&client.call(&read).await).unwrap();
    assert_eq!(current.entry.as_ref(), Some(&entry));
    assert_eq!(current.size, first.size);

    // The next entry replaces exactly the one it names: a publication naming no predecessor,
    // or an older one, cannot roll the principal back.
    let phone = env.org.device_of(alice.principal);
    let grown = kt_entry_of(
        alice.principal,
        &alice.credential,
        &[&alice.certificate, &phone.certificate],
    );
    assert_eq!(
        refused(
            &client
                .call(&KtPublish {
                    publication: env.org.sign_kt(publication(&grown, None, now())),
                })
                .await
        ),
        Outcome::CasConflict
    );
    let second: KtPublished = open_or_refusal(
        &client
            .call(&KtPublish {
                publication: env
                    .org
                    .sign_kt(publication(&grown, Some(first.entry), now())),
            })
            .await,
    )
    .unwrap();
    assert!(second.size > first.size);
    assert_eq!(
        refused(
            &client
                .call(&KtPublish {
                    publication: env
                        .org
                        .sign_kt(publication(&entry, Some(first.entry), now())),
                })
                .await
        ),
        Outcome::CasConflict
    );
    let current: KtCurrent = open_or_refusal(&client.call(&read).await).unwrap();
    assert_eq!(current.entry, Some(grown));
    // An entry for a principal of another org is not this org's to publish.
    let other = Org::new(false);
    let foreign = other.identity();
    let entry = kt_entry_of(
        foreign.principal,
        &foreign.credential,
        &[&foreign.certificate],
    );
    assert_eq!(
        refused(
            &client
                .call(&KtPublish {
                    publication: env.org.sign_kt(publication(&entry, None, now())),
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    broker.stop().await;
}
