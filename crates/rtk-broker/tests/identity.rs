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
use rtk_env::Clock;
use rtk_proto::{
    AuthorityEvent, ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial,
    PrincipalKind, SendAccepted, Signed, SignedControllerStatement,
};
use rtk_types::{ClientClass, DurationMs, Generation, Outcome, PrincipalId};
use std::sync::Arc;

on_both! {
    identity_events_are_journaled_at_the_sequencers_time_for_the_principals_devices => identity_journal;
    kt_publications_need_the_org_authority_and_the_entry_they_replace => kt_publications;
    the_org_authority_reads_and_writes_its_records_in_a_principals_journal => authority_journal;
    frames_sent_before_authority_access_and_journal_positions_are_served => earlier_frames;
    an_add_made_by_a_clock_that_is_ahead_is_refused_before_it_is_sequenced => clock_ahead;
    a_device_its_principal_removed_is_added_to_no_space => removed_device;
    a_clock_set_back_leaves_the_identity_journal_in_order => clock_set_back;
    a_run_of_large_entries_leaves_the_identity_journal_readable => large_entries;
    a_consent_statement_is_journaled_only_as_its_commitment => sealed_consent;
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

/// §12.9, §3.3: the journal goes to everybody who shares a space with the principal, so the broker
/// takes no statement that says in it whom they refuse, neither readable nor with its opening.
async fn sealed_consent(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let mut laptop = Client::connect(broker.addr, &env.ca, &alice).await;
    let manifest = rtk_proto::ConsentManifest {
        principal: alice.principal,
        version: 2,
        base_version: Some(1),
        rules: Vec::new(),
        issued_at: now(),
    };
    let narrow = ControllerStatementBody::ConsentNarrow(manifest.clone());
    let pull = ControllerStatementBody::MentionPull {
        space: rtk_types::SpaceId::from_bytes(random16()),
        sender: PrincipalId::from_bytes(random16()),
        device: alice.device,
        base: 0,
        expiry: now().saturating_add(DurationMs::from_days(1)),
    };
    let answer = ControllerStatementBody::AskAnswer {
        proposal: rtk_types::ProposalId::from_bytes(random16()),
        answer: rtk_proto::AskAnswer::Deny,
    };
    let readable = ControllerStatementBody::ConsentReplace(manifest);
    let opened = readable.clone().sealed(&mut OsRng).unwrap();
    let submit = |event| IdentitySubmit {
        event,
        authority: None,
    };
    let sealed = statement(alice.principal, opened.clone());
    let AuthorityEvent::ControllerSetChange(signed) = &sealed else {
        unreachable!()
    };
    let closed = AuthorityEvent::ControllerSetChange(signed.closed());
    for said in [
        statement(alice.principal, readable),
        sealed,
        statement(alice.principal, narrow),
        statement(alice.principal, pull),
        statement(alice.principal, answer),
    ] {
        assert_eq!(
            refused(&laptop.call(&submit(said)).await),
            Outcome::PolicyDenied
        );
    }
    let _: IdentityReceipt = open_or_refusal(&laptop.call(&submit(closed.clone())).await).unwrap();
    let log: IdentityLog = open_or_refusal(
        &laptop
            .call(&IdentityLogRead {
                principal: alice.principal,
                after: 0,
                authority: None,
                space: None,
                org: None,
            })
            .await,
    )
    .unwrap();
    let held: Vec<_> = log.entries.iter().map(|entry| &entry.event).collect();
    assert_eq!(held, [&closed]);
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
        authority: None,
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
                    authority: None,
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
                authority: None,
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
                authority: None,
                space: None,
                org: None,
            })
            .await,
    )
    .unwrap();
    assert_eq!(log.entries.len(), 2);
    assert_eq!(log.entries[0].event, change);
    assert_eq!(log.entries[0].receipt.statement, sequenced);
    assert_eq!(log.entries[1].event, veto);
    log.entries[1].receipt.verify(&broker.key).unwrap();
    let reading = now();
    let rest: IdentityLog = open_or_refusal(
        &laptop
            .call(&IdentityLogRead {
                principal: alice.principal,
                after: log.through,
                authority: None,
                space: None,
                org: None,
            })
            .await,
    )
    .unwrap();
    let read_at = rest
        .progress
        .as_ref()
        .unwrap()
        .verify(&broker.key)
        .unwrap()
        .read_at
        .unwrap();
    assert!(reading <= read_at && read_at <= now());
    assert!(rest.entries.is_empty());
    assert_eq!(rest.through, log.through);
    // The home authenticates both device keys before either leaf upgrades its journal
    // entitlement; endpoint-only KT evidence alone does not disclose the journal.
    let publication = env.org.sign_kt(KtPublication {
        org: env.org.id,
        entry: kt_entry_of(
            alice.principal,
            &alice.credential,
            &[&alice.certificate, &phone.id.certificate],
        ),
        previous: None,
        journal: log.through,
        issued_at: now(),
    });
    open_or_refusal::<KtPublished>(&laptop.call(&KtPublish { publication }).await).unwrap();
    // Nobody else reads it, but a member of a space Alice belongs to, through that space: her
    // identity events are broadcast to every space she belongs to (§4.6, §12.9), and she may
    // have no device left to broadcast them.
    let through = |space| IdentityLogRead {
        principal: alice.principal,
        after: 0,
        authority: None,
        space,
        org: None,
    };
    assert_eq!(
        refused(&mallory.call(&through(None)).await),
        Outcome::NotFound
    );
    let (shared, _) = space_with(&mut mallory, &mut [&mut laptop]).await;
    let (apart, _) = space_with(&mut mallory, &mut []).await;
    let eve = env.org.identity();
    let mut eve = Client::connect(broker.addr, &env.ca, &eve).await;
    let (eves, _) = space_with(&mut eve, &mut [&mut laptop]).await;
    assert_eq!(
        refused(&mallory.call(&through(Some(shared))).await),
        Outcome::NotFound,
        "legacy wire metadata in a new admission grants no journal access by default"
    );
    upgrade_journal(&mut laptop, &alice, shared, broker.id).await;
    let read: IdentityLog = open_or_refusal(&mallory.call(&through(Some(shared))).await).unwrap();
    assert_eq!(read, log);
    // Not through a space without her, nor one the reader is not a member of.
    for space in [apart, eves] {
        assert_eq!(
            refused(&mallory.call(&through(Some(space))).await),
            Outcome::NotFound
        );
    }
    assert_eq!(
        refused(&eve.call(&through(Some(shared))).await),
        Outcome::NotFound
    );
    // A member a commit removed reads it no more.
    let reader_id = env.org.identity();
    let mut reader = Client::connect(broker.addr, &env.ca, &reader_id).await;
    let (removal, _) = space_with(&mut eve, &mut [&mut phone, &mut reader]).await;
    let phone_id = phone.id.clone();
    upgrade_journal(&mut phone, &phone_id, removal, broker.id).await;
    let read: IdentityLog = open_or_refusal(&reader.call(&through(Some(removal))).await).unwrap();
    assert_eq!(read, log);
    open_or_refusal::<SendAccepted>(
        &eve.call(&commit(
            &eve.id,
            removal,
            1,
            Generation(1),
            &[],
            &[reader_id.device],
        ))
        .await,
    )
    .unwrap();
    assert_eq!(
        refused(&reader.call(&through(Some(removal))).await),
        Outcome::NotFound
    );
    // The reader's device ID proves nothing on its own (§4.1, §4.9): another principal's device
    // certified under the same ID with its own key, or with the very key the commit admitted,
    // and the reader's own principal with a key no commit admitted, are not that member.
    let member = mallory.id.clone();
    mallory.close().await;
    let other = PrincipalId::from_bytes(random16());
    let other_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let same_key_principal = PrincipalId::from_bytes(random16());
    let rekeyed_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let impostors = [
        Identity {
            principal: same_key_principal,
            device: member.device,
            certificate: env.org.enrolled(
                same_key_principal,
                member.device,
                &member.key,
                ClientClass::Native,
            ),
            key: member.key.clone(),
            credential: env.org.credential(same_key_principal, PrincipalKind::Agent),
        },
        Identity {
            principal: other,
            device: member.device,
            certificate: env
                .org
                .enrolled(other, member.device, &other_key, ClientClass::Native),
            key: other_key,
            credential: env.org.credential(other, PrincipalKind::Agent),
        },
        Identity {
            principal: member.principal,
            device: member.device,
            certificate: env.org.enrolled(
                member.principal,
                member.device,
                &rekeyed_key,
                ClientClass::Native,
            ),
            key: rekeyed_key,
            credential: member.credential.clone(),
        },
    ];
    for impostor in &impostors {
        let mut client = Client::connect(broker.addr, &env.ca, impostor).await;
        assert_eq!(
            refused(&client.call(&through(Some(shared))).await),
            Outcome::NotFound
        );
        client.close().await;
    }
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
        journal: 0,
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
    assert_eq!(current.entry.as_ref(), Some(&grown));
    // An entry built before the principal's latest journaled identity event would roll it
    // back: only one that reflects the journal through its head replaces the current entry.
    let journaled: IdentityReceipt = open_or_refusal(
        &client
            .call(&IdentitySubmit {
                event: statement(
                    alice.principal,
                    ControllerStatementBody::Veto { change: [7; 32] },
                ),
                authority: None,
            })
            .await,
    )
    .unwrap();
    let head = journaled.receipt.statement.position;
    let stale = KtPublication {
        journal: head - 1,
        ..publication(&grown, Some(second.entry), now())
    };
    assert_eq!(
        refused(
            &client
                .call(&KtPublish {
                    publication: env.org.sign_kt(stale.clone()),
                })
                .await
        ),
        Outcome::CasConflict
    );
    let _: KtPublished = open_or_refusal(
        &client
            .call(&KtPublish {
                publication: env.org.sign_kt(KtPublication {
                    journal: head,
                    ..stale
                }),
            })
            .await,
    )
    .unwrap();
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

async fn authority_journal(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let operator = env.org.identity();
    let mut laptop = Client::connect(broker.addr, &env.ca, &alice).await;
    let mut operator = Client::connect(broker.addr, &env.ca, &operator).await;
    // Alice is in KT, published by her org's identity authority.
    let entry = kt_entry_of(alice.principal, &alice.credential, &[&alice.certificate]);
    let _: KtPublished = open_or_refusal(
        &laptop
            .call(&KtPublish {
                publication: env.org.sign_kt(KtPublication {
                    org: env.org.id,
                    entry,
                    previous: None,
                    journal: 0,
                    issued_at: now(),
                }),
            })
            .await,
    )
    .unwrap();
    let change = statement(
        alice.principal,
        ControllerStatementBody::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::SetThresholds {
                use_threshold: 1,
                change_threshold: 1,
            },
            proposed_at: now(),
        },
    );
    let _: IdentityReceipt = open_or_refusal(
        &laptop
            .call(&IdentitySubmit {
                event: change.clone(),
                authority: None,
            })
            .await,
    )
    .unwrap();

    // The org's identity authority reads Alice's journal through any session, with an access
    // its key signs for her.
    let read = |authority| IdentityLogRead {
        principal: alice.principal,
        after: 0,
        authority,
        space: None,
        org: None,
    };
    let log: IdentityLog = open_or_refusal(
        &operator
            .call(&read(Some(
                env.org.authority_access(alice.principal, now()),
            )))
            .await,
    )
    .unwrap();
    assert_eq!(log.entries.len(), 1);
    assert_eq!(log.entries[0].event, change);
    // Not without it, not with an access for someone else, a stale one, or another org's.
    assert_eq!(
        refused(&operator.call(&read(None)).await),
        Outcome::NotFound
    );
    let bob = env.org.identity();
    assert_eq!(
        refused(
            &operator
                .call(&read(Some(env.org.authority_access(bob.principal, now()))))
                .await
        ),
        Outcome::PolicyDenied
    );
    let stale = now()
        .as_millis()
        .saturating_sub(DurationMs::from_hours(1).as_millis());
    assert_eq!(
        refused(
            &operator
                .call(&read(Some(env.org.authority_access(
                    alice.principal,
                    rtk_types::Timestamp::from_millis(stale),
                ))))
                .await
        ),
        Outcome::PolicyDenied
    );
    let other = Org::new(false);
    let mut foreign = env.org.authority_access(alice.principal, now());
    foreign.access = other.sign_as_authority(foreign.access.statement.clone());
    assert_eq!(
        refused(&operator.call(&read(Some(foreign))).await),
        Outcome::SignatureInvalid
    );

    // It journals its own veto of Alice's change there; her devices read it back.
    let AuthorityEvent::ControllerSetChange(signed) = &change else {
        unreachable!()
    };
    let veto = rtk_identity::IdentityRecord::AuthorityVeto {
        veto: env
            .org
            .sign_as_authority(rtk_identity::IdentityAuthorityVeto {
                principal: alice.principal,
                change: signed.digest().unwrap(),
            }),
        authority: env.org.anchor.authorities[0].clone(),
    };
    let event = AuthorityEvent::IdentityRecord {
        principal: alice.principal,
        record: veto.encode().unwrap(),
    };
    assert_eq!(
        refused(
            &operator
                .call(&IdentitySubmit {
                    event: event.clone(),
                    authority: None,
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    let receipt: IdentityReceipt = open_or_refusal(
        &operator
            .call(&IdentitySubmit {
                event: event.clone(),
                authority: Some(env.org.authority_access(alice.principal, now())),
            })
            .await,
    )
    .unwrap();
    assert_eq!(receipt.receipt.statement.principal, alice.principal);
    let log: IdentityLog = open_or_refusal(&laptop.call(&read(None)).await).unwrap();
    assert_eq!(log.entries.len(), 2);
    assert_eq!(log.entries[1].event, event);
    // Nothing but the authority's own records goes in under its access.
    assert_eq!(
        refused(
            &operator
                .call(&IdentitySubmit {
                    event: statement(
                        alice.principal,
                        ControllerStatementBody::Veto { change: [3; 32] },
                    ),
                    authority: Some(env.org.authority_access(alice.principal, now())),
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    // Its re-issuance of Alice goes in; a recovery a device announced does not, even with an
    // authority certificate attached, and neither does a record about anyone else or one its
    // key did not sign.
    let announcement = |kind, signer, principal| rtk_identity::RecoveryAnnouncement {
        principal,
        kind,
        signer,
        device: None,
        approving_device: None,
        removed_device: None,
        replacement: None,
        org: Some(env.org.id),
        controller_set: None,
        proposed_at: now(),
    };
    let recovery = |announcement: rtk_proto::Signed<rtk_identity::RecoveryAnnouncement>| {
        AuthorityEvent::IdentityRecord {
            principal: alice.principal,
            record: rtk_identity::IdentityRecord::Recovery {
                announcement,
                authority: Some(env.org.anchor.authorities[0].clone()),
                certificate: None,
                controllers: None,
                code: None,
            }
            .encode()
            .unwrap(),
        }
    };
    let submit = |event| IdentitySubmit {
        event,
        authority: Some(env.org.authority_access(alice.principal, now())),
    };
    let reissue = recovery(env.org.sign_as_authority(announcement(
        rtk_identity::RecoveryEventKind::IdentityReissued,
        rtk_identity::AnnouncementSigner::Authority,
        alice.principal,
    )));
    let _: IdentityReceipt = open_or_refusal(&operator.call(&submit(reissue)).await).unwrap();
    let device_signed = recovery(
        rtk_proto::Signed::sign(
            rtk_identity::RecoveryAnnouncement {
                device: Some(alice.device),
                approving_device: Some(alice.device),
                ..announcement(
                    rtk_identity::RecoveryEventKind::NewDevice,
                    rtk_identity::AnnouncementSigner::Device(alice.device),
                    alice.principal,
                )
            },
            &alice.key,
        )
        .unwrap(),
    );
    let about_bob = recovery(env.org.sign_as_authority(announcement(
        rtk_identity::RecoveryEventKind::IdentityReissued,
        rtk_identity::AnnouncementSigner::Authority,
        bob.principal,
    )));
    let other_key = recovery(other.sign_as_authority(announcement(
        rtk_identity::RecoveryEventKind::ControllerSetReestablished,
        rtk_identity::AnnouncementSigner::Authority,
        alice.principal,
    )));
    let veto_of_bob = AuthorityEvent::IdentityRecord {
        principal: alice.principal,
        record: rtk_identity::IdentityRecord::AuthorityVeto {
            veto: env
                .org
                .sign_as_authority(rtk_identity::IdentityAuthorityVeto {
                    principal: bob.principal,
                    change: [4; 32],
                }),
            authority: env.org.anchor.authorities[0].clone(),
        }
        .encode()
        .unwrap(),
    };
    for event in [device_signed, about_bob, other_key, veto_of_bob] {
        assert_eq!(
            refused(&operator.call(&submit(event)).await),
            Outcome::PolicyDenied
        );
    }
    broker.stop().await;
}

/// The identity frames a client sent before an identity authority's access and journal
/// positions existed, with the same capability and operation as the current ones.
mod earlier {
    use rtk_broker::wire::{IdentityLogRead, IdentitySubmit, KtPublish};
    use rtk_proto::{AuthorityEvent, FrameBody, Signed};
    use rtk_types::{OrgId, PrincipalId, Timestamp};
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    pub struct Submit {
        pub event: AuthorityEvent,
    }

    #[derive(Serialize, Deserialize)]
    pub struct LogRead {
        pub principal: PrincipalId,
        pub after: u64,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Publication {
        pub org: OrgId,
        pub entry: rtk_kt::KtEntry,
        pub previous: Option<[u8; 32]>,
        pub issued_at: Timestamp,
    }

    impl rtk_proto::Statement for Publication {
        fn statement_class(&self) -> rtk_crypto::StatementClass {
            rtk_crypto::StatementClass::new(
                "ratatoskr.broker.kt-publication",
                rtk_crypto::KeyClass::IdentityAuthority,
            )
        }
    }

    #[derive(Serialize, Deserialize)]
    pub struct Publish {
        pub publication: Signed<Publication>,
    }

    impl FrameBody for Submit {
        const CAP: &'static str = <IdentitySubmit as FrameBody>::CAP;
        const OP: &'static str = <IdentitySubmit as FrameBody>::OP;
    }
    impl FrameBody for LogRead {
        const CAP: &'static str = <IdentityLogRead as FrameBody>::CAP;
        const OP: &'static str = <IdentityLogRead as FrameBody>::OP;
    }
    impl FrameBody for Publish {
        const CAP: &'static str = <KtPublish as FrameBody>::CAP;
        const OP: &'static str = <KtPublish as FrameBody>::OP;
    }
}

/// Architecture §4.2, §19: a client written before these fields existed is still served. Its
/// submission is journaled, its read answered, and its KT publication, which names no journal
/// position, reflects the empty journal only: accepted for a principal with no identity event,
/// refused as stale for one with an event.
async fn earlier_frames(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let bob = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &alice).await;
    let veto = statement(
        alice.principal,
        ControllerStatementBody::Veto { change: [7; 32] },
    );
    let receipt: IdentityReceipt = open_or_refusal(
        &client
            .call(&earlier::Submit {
                event: veto.clone(),
            })
            .await,
    )
    .unwrap();
    let sequenced = receipt.receipt.verify(&broker.key).unwrap().clone();
    assert_eq!(sequenced.principal, alice.principal);
    let log: IdentityLog = open_or_refusal(
        &client
            .call(&earlier::LogRead {
                principal: alice.principal,
                after: 0,
            })
            .await,
    )
    .unwrap();
    assert_eq!(log.entries.len(), 1);
    assert_eq!(log.entries[0].event, veto);

    let publish = |entry: &rtk_kt::KtEntry| earlier::Publish {
        publication: env.org.sign_as_authority(earlier::Publication {
            org: env.org.id,
            entry: entry.clone(),
            previous: None,
            issued_at: now(),
        }),
    };
    let entry = kt_entry_of(bob.principal, &bob.credential, &[&bob.certificate]);
    let published: KtPublished = open_or_refusal(&client.call(&publish(&entry)).await).unwrap();
    assert_eq!(published.entry, kt_entry_digest(&entry).unwrap());
    let current: KtCurrent = open_or_refusal(
        &client
            .call(&KtRead {
                principal: bob.principal,
            })
            .await,
    )
    .unwrap();
    assert_eq!(current.entry, Some(entry));
    let entry = kt_entry_of(alice.principal, &alice.credential, &[&alice.certificate]);
    assert_eq!(
        refused(&client.call(&publish(&entry)).await),
        Outcome::CasConflict
    );
    broker.stop().await;
}

/// Every computer's clock is set back by a little now and then. The principal's devices take its
/// journal in order, so an entry made after that is not dated before the last one. A clock that was
/// days ahead is another matter: going on from its last entry would date the journal in the future.
async fn clock_set_back(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let days = DurationMs::from_days(40);
    let mut options = Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    // One session throughout: a client's own clock is right, so none begins while this one is ahead.
    options.limits.session_ttl_ms = 2 * days.as_millis();
    let broker = env.start(options).await;
    let alice = env.org.identity();
    let mut laptop = Client::connect(broker.addr, &env.ca, &alice).await;
    let mut times = Vec::new();
    let start = clock.now();
    for (byte, at) in [
        (1, start),
        (
            2,
            rtk_types::Timestamp::from_millis(start.as_millis() - 2_000),
        ),
        (
            3,
            rtk_types::Timestamp::from_millis(start.as_millis() - 1_000),
        ),
        (4, start.saturating_add(DurationMs::from_secs(5))),
        (5, start.saturating_add(days)),
        (6, start.saturating_add(DurationMs::from_secs(6))),
    ] {
        clock.set(at);
        let receipt: IdentityReceipt = open_or_refusal(
            &laptop
                .call(&IdentitySubmit {
                    event: statement(
                        alice.principal,
                        ControllerStatementBody::Veto { change: [byte; 32] },
                    ),
                    authority: None,
                })
                .await,
        )
        .unwrap();
        times.push(
            receipt
                .receipt
                .verify(&broker.key)
                .unwrap()
                .sequenced_at
                .as_millis()
                - start.as_millis(),
        );
    }
    assert_eq!(times, [0, 1, 2, 5_000, days.as_millis(), 6_000]);
    laptop.close().await;
    broker.stop().await;
}

/// Members judge an Add at the time it is sequenced, and one they refuse ends the space for them
/// (§4.3). So the broker takes none that is dated later than they accept, and the space goes on.
async fn clock_ahead(env: Env) {
    let broker = env.start(Start::default()).await;
    let (owner, guest) = (env.org.identity(), env.org.identity());
    let mut owner = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut owner).await;
    let valid = commit(&owner.id, space, 0, Generation(1), &[&guest], &[]);
    let made_ahead = |ahead: DurationMs| {
        let mut commit = valid.clone();
        let mut consent = commit.consents[0].statement.clone();
        consent.expiry = now()
            .saturating_add(DurationMs::from_hours(1))
            .saturating_add(ahead);
        commit.consents[0] = Signed::sign(consent, &guest.key).unwrap();
        commit
    };
    let late = made_ahead(DurationMs::from_mins(3));
    assert_eq!(refused(&owner.call(&late).await), Outcome::PolicyInputStale);
    // Clocks differ a little everywhere.
    let close = made_ahead(DurationMs::from_secs(20));
    open_or_refusal::<SendAccepted>(&owner.call(&close).await).unwrap();
    owner.close().await;
    broker.stop().await;
}

/// Members that heard of a removal refuse the device and others would take it, so the broker, whose
/// journal has the removal, sequences no Add of it (§4.3, §4.6). The date the removal gives itself
/// decides nothing.
async fn removed_device(env: Env) {
    let broker = env.start(Start::default()).await;
    let (owner, guest) = (env.org.identity(), env.org.identity());
    let mut owner = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut guest = Client::connect(broker.addr, &env.ca, &guest).await;
    let space = create_space(&mut owner).await;
    let removal = Signed::sign(
        rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: guest.id.principal,
            device: guest.id.device,
            removed_at: rtk_types::Timestamp::from_millis(1),
        },
        &guest.id.key,
    )
    .unwrap();
    let record = rtk_identity::IdentityRecord::DeviceSet(rtk_identity::DeviceSetChange::Removed {
        removal,
        signer: guest.id.key.verifying_key(),
    });
    let submit = IdentitySubmit {
        event: rtk_identity::IdentityEvent::Record(record)
            .to_authority()
            .unwrap(),
        authority: None,
    };
    open_or_refusal::<IdentityReceipt>(&guest.call(&submit).await).unwrap();
    let add = commit(&owner.id, space, 0, Generation(1), &[&guest.id], &[]);
    assert_eq!(refused(&owner.call(&add).await), Outcome::NotAdmitted);
    // It is out here as well, on a broker without an enrollment service too (§4.7).
    assert_eq!(guest.ended(WAIT).await, Some(Some(Outcome::PolicyDenied)));
    let again = Client::establish(broker.addr, &env.ca, &guest.id, Binding::Exporter).await;
    assert_eq!(again.err(), Some(Outcome::PolicyDenied));
    // The principal's other device is none the worse for it.
    let other = env.org.device_of(guest.id.principal);
    let add = commit(&owner.id, space, 0, Generation(1), &[&other], &[]);
    open_or_refusal::<SendAccepted>(&owner.call(&add).await).unwrap();
    owner.close().await;
    broker.stop().await;
}

/// §4.6: one device writes entries as large as the broker takes them. A page ends by its size too, so
/// it always fits what a client and a peer broker take, and the pages together hold every entry.
async fn large_entries(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let mut session = Client::connect(broker.addr, &env.ca, &alice).await;
    let mut written = Vec::new();
    for base_version in 0..12 {
        let event = statement(
            alice.principal,
            ControllerStatementBody::ControllerChange {
                base_version,
                change: ControllerSetChange::AddKey(KeyMaterial::Ssh("a".repeat(120 * 1024))),
                proposed_at: now(),
            },
        );
        let submit = IdentitySubmit {
            event,
            authority: None,
        };
        let journaled: IdentityReceipt = open_or_refusal(&session.call(&submit).await).unwrap();
        written.push(journaled.receipt.statement.position);
    }
    let mut read = Vec::new();
    let mut after = 0;
    loop {
        let page = IdentityLogRead {
            principal: alice.principal,
            after,
            authority: None,
            space: None,
            org: None,
        };
        let page: IdentityLog = open_or_refusal(&session.call(&page).await).unwrap();
        // 128 entries, the most a page holds, would be 15 MiB at this size.
        assert!(rtk_codec::to_vec(&page).unwrap().len() < 1024 * 1024);
        if page.through == after {
            break;
        }
        read.extend(
            page.entries
                .iter()
                .map(|entry| entry.receipt.statement.position),
        );
        after = page.through;
    }
    assert_eq!(read, written);
}
