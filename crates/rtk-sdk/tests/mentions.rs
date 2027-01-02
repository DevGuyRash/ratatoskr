//! Role epochs, group rights, and scoped target resolution through public SDK operations.
mod common;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Mention, MentionTarget, PrincipalKind};
use rtk_sdk::{BrokerClient, MentionResult, RoleMutation, RoleWrite, SpaceKind};
use rtk_types::{Generation, HasOutcome, Outcome, PrincipalId, SpaceId, ThreadId};
use std::collections::BTreeSet;

fn text(space: SpaceId, thread: ThreadId, text: &str, mention: Mention) -> rtk_sdk::Compose {
    let mut compose = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    compose.mentions.push(mention);
    compose
}

/// Sequence the next version of `reviewers` from Alice and wait until both members hold it.
async fn role(
    alice: &Member,
    a: &BrokerClient,
    bob: &Member,
    space: SpaceId,
    expected: u64,
    holders: BTreeSet<PrincipalId>,
    rights: &[&str],
) {
    let id = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "reviewers".into(),
                expected: Generation(expected),
                rights: rights
                    .iter()
                    .map(|right| rtk_policy::Right::new(*right).unwrap())
                    .collect(),
                constraints: BTreeSet::new(),
                holders,
                parents: Vec::new(),
                expires: None,
                reason: "who reviews".into(),
                stop: BTreeSet::new(),
            },
            if expected == 0 {
                RoleMutation::Create
            } else {
                RoleMutation::Edit
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    for member in [alice, bob] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .role_record(space, "reviewers".into())
                .await
                .is_ok_and(|record| record.version == Generation(expected + 1))
        })
        .await;
    }
}

async fn roles<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4801, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 4802, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let thread_text = "ask @reviewers";
    let mention = |role: &str, membership_epoch| Mention {
        target: MentionTarget::Role {
            role: role.into(),
            membership_epoch,
        },
        start: 4,
        end: 14,
    };
    // A role the space does not have is plain text, and @all needs its own right.
    for (role, refusal) in [
        ("reviewers", Outcome::MentionUnresolved),
        (rtk_sdk::ALL_MEMBERS_ROLE, Outcome::PolicyDenied),
    ] {
        assert_eq!(
            alice
                .endpoint
                .send(text(space, thread, thread_text, mention(role, 0)))
                .await
                .unwrap_err()
                .outcome(),
            refusal
        );
    }
    // The role is the space's named role, and its version is the membership epoch.
    role(&alice, &a, &bob, space, 0, [bob.principal].into(), &[]).await;
    let queued = text(space, thread, thread_text, mention("reviewers", 0));
    let id = alice.endpoint.send(queued).await.unwrap();
    // Bob leaves the role after the mention: it addressed him all the same.
    role(&alice, &a, &bob, space, 1, BTreeSet::new(), &[]).await;
    assert_eq!(
        alice
            .endpoint
            .send(text(space, thread, thread_text, mention("reviewers", 1)))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale,
        "a mention addresses the membership in force when it is sent"
    );
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert!(
        bob.endpoint
            .inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .mentioned
    );
    assert!(
        alice
            .endpoint
            .mention_results(message)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        bob.endpoint
            .resolve_scoped_mention(space, BTreeSet::new(), alice.principal)
            .await
            .unwrap(),
        MentionResult::Unresolved
    );
    assert_eq!(
        bob.endpoint
            .resolve_scoped_mention(space, BTreeSet::from([thread]), alice.principal)
            .await
            .unwrap(),
        MentionResult::Valid
    );
    assert_eq!(
        bob.endpoint
            .resolve_scoped_mention(
                space,
                BTreeSet::from([thread]),
                rtk_types::PrincipalId::from_bytes([91; 16])
            )
            .await
            .unwrap(),
        MentionResult::Unresolved
    );
    // The role regains Bob, and lets Alice mention everybody.
    role(
        &alice,
        &a,
        &bob,
        space,
        2,
        [alice.principal, bob.principal].into(),
        &["mention:all"],
    )
    .await;
    let id = alice
        .endpoint
        .send(text(
            space,
            thread,
            thread_text,
            mention(rtk_sdk::ALL_MEMBERS_ROLE, 0),
        ))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let group = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(group).await.unwrap().is_some()
    })
    .await;
    assert!(
        bob.endpoint
            .inbox_entry(group)
            .await
            .unwrap()
            .unwrap()
            .mentioned
    );
    assert!(
        alice
            .endpoint
            .mention_results(group)
            .await
            .unwrap()
            .is_empty()
    );
    let mut group_wake = text(
        space,
        thread,
        thread_text,
        mention(rtk_sdk::ALL_MEMBERS_ROLE, 0),
    );
    group_wake.wake = rtk_types::WakeLevel::Normal;
    group_wake.wake_targets.insert(bob.principal);
    assert_eq!(
        alice.endpoint.send(group_wake).await.unwrap_err().outcome(),
        Outcome::WakeDenied {
            reason: Some(rtk_types::WakeReason::NoRight)
        },
        "even a single group wake requires multicast permission"
    );
    // Pull needs explicit target permission and still applies only to an expanded audience.
    let rtk_sdk::SdkError::CeremonyRequired(proposal) = bob
        .endpoint
        .allow_mention_pull(space, alice.principal, true)
        .await
        .unwrap_err()
    else {
        panic!("pull loosening needs a ceremony")
    };
    bob.endpoint
        .verify_client_release(
            common::release::reviewed(1),
            common::release::update(1, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let rendered = bob.endpoint.proposal(proposal).await.unwrap();
    let denied = bob
        .endpoint
        .confirm_proposal(
            rendered.proposal.clone(),
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SharedShell,
        )
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .confirm_mention_pull(denied)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    // A co-located device cannot upgrade its class by signing a SeparateDevice label.
    use rtk_crypto::KeyStore;
    let key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let forged_channel = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: rendered.proposal.id,
            class: rendered.proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: bob.device,
            confirmed_at: pki.now(),
        },
        &key,
    )
    .unwrap();
    let original = bob
        .endpoint
        .posture(bob.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    let mut colocated = original.clone();
    colocated.generation = rtk_types::Generation(2);
    colocated.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
    for controller in &mut colocated.controllers {
        controller.separation = rtk_types::ControllerSeparation::Cc3;
        controller.on_agent_host = true;
    }
    bob.endpoint
        .record_posture(rtk_proto::Signed::sign(colocated, &pki.root).unwrap())
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .confirm_mention_pull(forged_channel)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    let mut restored = original;
    restored.generation = rtk_types::Generation(3);
    bob.endpoint
        .record_posture(rtk_proto::Signed::sign(restored, &pki.root).unwrap())
        .await
        .unwrap();
    let confirmation = bob
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    bob.endpoint
        .confirm_mention_pull(confirmation.clone())
        .await
        .unwrap();
    let pulls = bob.endpoint.mention_pull_allowances().await.unwrap();
    assert_eq!(pulls.len(), 1);
    assert_eq!(pulls[0].device, bob.device);
    assert_eq!(pulls[0].sender, alice.principal);
    assert_eq!(pulls[0].space, space);
    assert!(pulls[0].expiry > bob.endpoint.now());
    assert!(
        bob.endpoint
            .confirm_mention_pull(confirmation)
            .await
            .is_err(),
        "a confirmation cannot be replayed"
    );
    let id = bob
        .endpoint
        .set_subscription(space, thread, false)
        .await
        .unwrap();
    let left = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= left
    })
    .await;
    // Bob consented to being pulled in. A message to subscribers alone still
    // gives him no flag, even though he can read the thread.
    let (ordinary, _) = alice
        .endpoint
        .send_mentions(space, thread, "ask Bob".into(), vec![(bob.principal, 4, 7)])
        .await
        .unwrap();
    a.wait_accepted(ordinary, WAIT).await.unwrap();
    let ordinary = alice.endpoint.sent_ref(ordinary).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(ordinary).await.unwrap().is_some()
    })
    .await;
    assert!(
        !bob.endpoint
            .inbox_entry(ordinary)
            .await
            .unwrap()
            .unwrap()
            .mentioned
    );
    let mut compose = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: thread_text.into(),
            supersedes: None,
        }),
    );
    compose.audience = rtk_proto::Audience::Principals(BTreeSet::from([bob.principal]));
    compose.mentions.push(mention("reviewers", 0));
    compose.wake = rtk_types::WakeLevel::Normal;
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert!(
        bob.endpoint
            .inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .mentioned
    );
    assert_eq!(
        bob.endpoint.dispatch(message).await.unwrap().level,
        rtk_types::WakeLevel::Normal,
        "the role routes one wake without requiring a principal ID"
    );
    let mut several = text(space, thread, thread_text, mention("reviewers", 0));
    several.wake = rtk_types::WakeLevel::Normal;
    several.wake_targets = [alice.principal, bob.principal].into();
    assert_eq!(
        alice.endpoint.send(several).await.unwrap_err().outcome(),
        Outcome::WakeDenied {
            reason: Some(rtk_types::WakeReason::NoRight)
        },
        "waking several members of a role needs `wake:multicast`, and the sender is told"
    );
    let agent = Member::enroll(pki, 4803, PrincipalKind::Agent).await;
    introduce(&alice, &agent).await;
    introduce(&bob, &agent).await;
    let agent_space = agent
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    assert_eq!(
        agent
            .endpoint
            .allow_mention_pull(agent_space, alice.principal, true)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    agent
        .endpoint
        .allow_mention_pull(agent_space, alice.principal, false)
        .await
        .unwrap();
    bob.endpoint
        .allow_mention_pull(space, alice.principal, false)
        .await
        .unwrap();
    // Refusing the sender's mentions turns only the references to Bob into plain
    // text. Neither a role nor @all reports his refusal or even his membership.
    use rtk_api::dto::MentionStateView::{MentionUnresolved, Valid};
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let deny = ConsentRule::new(
        ConsentSubject::Principal(alice.principal),
        ConsentAction::Mention,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    bob.narrow_consent(
        pki,
        vec![deny],
        &[
            ConsentAction::Contact,
            ConsentAction::Admission,
            ConsentAction::Dispatch,
            ConsentAction::Wake,
        ],
    )
    .await;
    let mut mixed = text(
        space,
        thread,
        "ask @reviewers @all @author",
        mention("reviewers", 0),
    );
    mixed.mentions.push(Mention {
        target: MentionTarget::Role {
            role: rtk_sdk::ALL_MEMBERS_ROLE.into(),
            membership_epoch: 0,
        },
        start: 15,
        end: 19,
    });
    mixed.mentions.push(Mention {
        target: MentionTarget::Principal(alice.principal),
        start: 20,
        end: 27,
    });
    mixed.audience = rtk_proto::Audience::Principals([alice.principal, bob.principal].into());
    let id = alice.endpoint.send(mixed).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let mixed = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(mixed).await.unwrap().is_some()
    })
    .await;
    assert!(
        !bob.endpoint
            .inbox_entry(mixed)
            .await
            .unwrap()
            .unwrap()
            .mentioned
    );
    let view = bob.endpoint.body(mixed).await.unwrap();
    assert_eq!(
        view.mentions.iter().map(|m| m.state).collect::<Vec<_>>(),
        [MentionUnresolved, MentionUnresolved, Valid]
    );
    assert_eq!(
        alice.endpoint.mention_results(mixed).await.unwrap(),
        vec![(alice.principal, MentionResult::Valid)]
    );
    a.close().await;
    b.close().await;
}
/// An agent hears of a mention in a thread it does not follow once its controllers allowed that member
/// to pull it in (§6.8, §12.9): two of them, for that member, and until it is stopped. What they
/// signed does not come back after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_controllers_let_a_mention_pull_it_in() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let alice = Member::enroll(&pki, 4811, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 4812, PrincipalKind::Agent).await;
    introduce(&alice, &agent).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &agent, &b, &alice).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let left = agent.endpoint.set_subscription(space, thread, false).await;
    let left = b.wait_accepted(left.unwrap(), WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= left
    })
    .await;
    // Alice's mention arrives, and is one for the agent or plain text. She addresses the message to it.
    let mentions = async |said: &str, expected: bool| {
        let whole = Mention {
            target: MentionTarget::Principal(agent.principal),
            start: 0,
            end: 5,
        };
        let mut compose = text(space, thread, said, whole);
        compose.audience = rtk_proto::Audience::Principals([agent.principal].into());
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let message = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&agent.endpoint, || async {
            let read = agent.endpoint.history_entry(message).await;
            let entry = agent.endpoint.inbox_entry(message).await.unwrap();
            read.unwrap().is_some() && entry.is_some_and(|entry| entry.mentioned) == expected
        })
        .await;
    };
    mentions("agent, first", false).await;

    let sign = |body: &rtk_proto::ControllerStatementBody, keys: &[rtk_crypto::SigningKey]| {
        rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal: agent.principal,
                body: body.clone(),
                signed_at: pki.now(),
            },
            &keys.iter().collect::<Vec<_>>(),
        )
        .unwrap()
    };
    let body = agent
        .endpoint
        .mention_pull_statement(space, alice.principal)
        .await
        .unwrap();
    let keys = common::controller_keys(agent.principal);
    for keys in [&keys[..1], &common::controller_keys(alice.principal)[..]] {
        let refused = agent.endpoint.accept_mention_pull(sign(&body, keys)).await;
        assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
    }
    mentions("agent, again", false).await;
    let decision = sign(&body, &keys);
    let accepted = agent.endpoint.accept_mention_pull(decision.clone()).await;
    accepted.unwrap();
    mentions("agent, please", true).await;

    // It takes no controller to stop it, and what they signed does not undo that.
    let stopped = agent
        .endpoint
        .allow_mention_pull(space, alice.principal, false);
    stopped.await.unwrap();
    let again = agent.endpoint.accept_mention_pull(decision).await;
    assert_eq!(again.unwrap_err().outcome(), Outcome::PolicyInputStale);
    mentions("agent, still", false).await;

    // A new allowance cannot survive the loss of a required signer.
    let body = agent
        .endpoint
        .mention_pull_statement(space, alice.principal)
        .await
        .unwrap();
    agent
        .endpoint
        .accept_mention_pull(sign(&body, &keys))
        .await
        .unwrap();
    assert_eq!(
        agent
            .endpoint
            .mention_pull_allowances()
            .await
            .unwrap()
            .len(),
        1
    );
    let old = rtk_proto::KeyMaterial::Ed25519(keys[1].verifying_key());
    let new =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Controller);
    let change = rtk_proto::ControllerStatementBody::ControllerChange {
        base_version: 1,
        proposed_at: pki.now(),
        change: rtk_proto::ControllerSetChange::ReplaceKey {
            old: old.id().unwrap(),
            new: rtk_proto::KeyMaterial::Ed25519(new.verifying_key()),
        },
    };
    common::consent::submits(&agent, &b, sign(&change, &keys)).await;
    assert!(
        agent
            .endpoint
            .mention_pull_allowances()
            .await
            .unwrap()
            .is_empty()
    );
    mentions("agent, after key change", false).await;
    a.close().await;
    b.close().await;
}
/// Group and role mentions are limited for each member and by when the space took them (§6.8, §15.2):
/// one member's flood silences nobody else, and a member who was away finds what was said meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_role_mentions_silences_only_its_sender() {
    let clock = common::OffClock::default();
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 4811, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 4812, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 4813, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let template = pki.template(SpaceTemplate::Team);
    let space = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = space.await.unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &carol, space).await;
    role(&alice, &a, &bob, space, 0, [bob.principal].into(), &[]).await;
    eventually(&carol.endpoint, || async {
        let held = carol.endpoint.role_record(space, "reviewers".into()).await;
        held.is_ok()
    })
    .await;

    b.close().await;
    let window = rtk_types::DurationMs::from_secs(60);
    let limits = rtk_sdk::WakeLimits {
        per_sender: 1,
        per_recipient: 64,
        window,
    };
    bob.reopen_with_wake(&pki, limits).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mentions = async |member: &Member, client: &BrokerClient| {
        let mention = Mention {
            target: MentionTarget::Role {
                role: "reviewers".into(),
                membership_epoch: 0,
            },
            start: 4,
            end: 14,
        };
        let queued = text(space, thread, "ask @reviewers", mention);
        let id = member.endpoint.send(queued).await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        member.endpoint.sent_ref(id).await.unwrap()
    };
    let mut sent = vec![
        (mentions(&alice, &a).await, true),
        (mentions(&alice, &a).await, false),
        (mentions(&carol, &c).await, true),
    ];
    clock.advance(window);
    sent.push((mentions(&alice, &a).await, true));

    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    for (message, mentioned) in sent {
        eventually(&bob.endpoint, || async {
            bob.endpoint.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
        assert_eq!(entry.mentioned, mentioned, "{message:?}");
    }
    for client in [a, b, c] {
        client.close().await;
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mention_roles_on_sqlite() {
    let pki = common::system_pki();
    roles(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mention_roles_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    roles(&pki, &broker).await;
}
