#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! Bridged identities and typed operations (PRD §17.6): an unlinked platform user is
//! bridge-asserted; a link needs a one-time code confirmed on an enrolled device; a typed
//! operation from a linked account is a proposal the principal confirms, once, under its own
//! authority.
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/world.rs"]
mod world;
use rtk_bridges::{Platform, inbound::Inbound, outbound::operation_descriptors, principal};

use rtk_proto::CeremonyChannel;
use rtk_types::{DurationMs, Outcome};
use std::sync::Arc;
use world::{
    NoFiles, OffsetClock, SERIAL, Scenario, account, challenged, code_sent_to_bob, confirmation,
    link_bob, until, verdict,
};

#[test]
fn an_unlinked_user_is_bridge_asserted_and_a_linked_one_speaks_via_the_bridge_for_its_principal() {
    world::on_large_stack(an_unlinked_user_is_bridge_asserted_and_a_linked_one_speaks_via_the_bridge_for_its_principal_journey);
}
async fn an_unlinked_user_is_bridge_asserted_and_a_linked_one_speaks_via_the_bridge_for_its_principal_journey()
 {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let before = s
        .slack_event("ev-1", "U-bob", "channel", "ts-1", "before linking")
        .await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(before), &NoFiles, &*s.m)
        .await
        .unwrap();
    let (_, proposal) = challenged(&s).await;
    let confirm = principal::confirm_link(
        &s.bob.endpoint,
        &s.b,
        s.space,
        s.id,
        proposal.id,
        code_sent_to_bob(&s),
        confirmation(&s, &proposal, CeremonyChannel::SeparateDevice),
    )
    .await
    .unwrap();
    assert_eq!(verdict(&s, confirm).await, None, "linked");
    let after = s
        .slack_event("ev-2", "U-bob", "channel", "ts-2", "after linking")
        .await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(after), &NoFiles, &*s.m)
        .await
        .unwrap();
    let messages = s.bridged_messages_count(2).await;
    assert_eq!(messages[0]["trust"], "BridgeAsserted");
    let linked = &messages[1]["trust"]["Linked"];
    assert_eq!(linked["principal"], s.bob.principal.to_string());
    assert_eq!(linked["via"], "bridge");
    assert_eq!(linked["on_behalf_of"], s.bob.principal.to_string());
    let refused = principal::unlink(
        &s.carol.endpoint,
        &s.c,
        s.space,
        s.id,
        account(),
        s.bob.principal,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&s, refused).await, Some(Outcome::PolicyDenied));
    assert!(
        s.bridge
            .identities()
            .linked(&account())
            .await
            .unwrap()
            .is_some()
    );
    let ended = principal::unlink(
        &s.alice.endpoint,
        &s.a,
        s.space,
        s.id,
        account(),
        s.bob.principal,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&s, ended).await, None);
    sdk::eventually(&s.bob.endpoint, || async {
        for row in s.bob.endpoint.history(s.space).await.unwrap() {
            if let Ok(body) = s.bob.endpoint.body(row.message).await
                && let rtk_proto::Payload::Text(text) = body.payload
                && text.text.contains("administrator stopped use")
                && body
                    .mentions
                    .iter()
                    .any(|m| m.target == rtk_proto::MentionTarget::Principal(s.bob.principal))
            {
                return true;
            }
        }
        false
    })
    .await;
    let next = s
        .slack_event("ev-3", "U-bob", "channel", "ts-3", "after unlink")
        .await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(next), &NoFiles, &*s.m)
        .await
        .unwrap();
    assert!(
        s.bridge
            .identities()
            .linked(&account())
            .await
            .unwrap()
            .is_some(),
        "the administrator only stops use here"
    );
    let personal = principal::unlink(
        &s.bob.endpoint,
        &s.b,
        s.space,
        s.id,
        account(),
        s.bob.principal,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&s, personal).await, None);
    assert!(
        s.bridge
            .identities()
            .linked(&account())
            .await
            .unwrap()
            .is_none()
    );
    let absent = principal::unlink(
        &s.alice.endpoint,
        &s.a,
        s.space,
        s.id,
        account(),
        s.bob.principal,
    )
    .await
    .unwrap();
    assert_eq!(verdict(&s, absent).await, None);
    let mut notices = 0;
    for row in s.alice.endpoint.history(s.space).await.unwrap() {
        if let Ok(body) = s.alice.endpoint.body(row.message).await
            && let rtk_proto::Payload::Text(text) = body.payload
            && text.text.contains("administrator stopped use")
        {
            notices += 1;
        }
    }
    assert_eq!(notices, 1, "an absent link generates no extra notice");
    let later = s.bridged_messages_count(3).await;
    assert_eq!(later[1], messages[1]);
    assert_eq!(later[2]["trust"], "BridgeAsserted");
}

#[test]
fn leaving_the_last_shared_space_ends_the_link() {
    world::on_large_stack(after_removal);
}
async fn after_removal() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    link_bob(&s).await;
    let removal = s
        .alice
        .endpoint
        .remove_device(s.space, s.bob.device)
        .await
        .unwrap();
    s.a.wait_accepted(removal, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        !s.member
            .endpoint
            .space_info(s.space)
            .await
            .unwrap()
            .members
            .contains(&s.bob.principal)
    })
    .await;
    assert!(
        s.bridge
            .identities()
            .linked(&account())
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn an_organization_expulsion_ends_the_account_link() {
    world::on_large_stack(expelled_account);
}

async fn expelled_account() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    link_bob(&s).await;
    let pki = &s.world.pki;
    let principal = s.bob.principal;
    let endpoint = &s.member.endpoint;
    let position = endpoint
        .identity_notices_of(principal)
        .await
        .unwrap()
        .iter()
        .map(|notice| notice.receipt.statement.position)
        .max()
        .unwrap_or(0)
        + 1;
    let notice = sdk::recovery::journaled(
        pki,
        position,
        pki.now(),
        rtk_identity::IdentityRecord::Expulsion {
            expulsion: rtk_proto::Signed::sign(
                rtk_identity::Expulsion {
                    device: None,
                    principal,
                    org: pki.org,
                    at: pki.now(),
                },
                &pki.authority,
            )
            .unwrap(),
            authority: pki.authority_cert.clone(),
        },
    );
    let thread = s
        .bob
        .endpoint
        .space_info(s.space)
        .await
        .unwrap()
        .main_thread;
    let sent = s
        .bob
        .endpoint
        .send(rtk_sdk::Compose::new(
            s.space,
            thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.identity".into(),
                body: rtk_codec::to_vec(&notice).unwrap(),
            }),
        ))
        .await
        .unwrap();
    s.b.wait_accepted(sent, sdk::WAIT).await.unwrap();
    sdk::eventually(endpoint, || async {
        endpoint.identity_ended(principal).await.unwrap()
    })
    .await;
    assert!(
        s.bridge
            .identities()
            .linked(&account())
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_wrong_code_a_lapsed_code_and_a_shared_shell_do_not_link() {
    world::on_large_stack(a_wrong_code_a_lapsed_code_and_a_shared_shell_do_not_link_journey);
}
async fn a_wrong_code_a_lapsed_code_and_a_shared_shell_do_not_link_journey() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(Arc::new(clock.clone())).await;
    let (_, proposal) = challenged(&s).await;
    let code = code_sent_to_bob(&s);
    let before = s.fake.count();
    let registration = s.bridge.registration(s.id).await.unwrap();
    let other = principal::request_link(&s.alice.endpoint, &s.a, s.space, s.id, account())
        .await
        .unwrap();
    until(&s.alice.endpoint, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        principal::challenge(&s.alice.endpoint, s.space, s.member.principal, other)
            .await
            .unwrap()
    })
    .await;
    assert_eq!(s.fake.count(), before + 1);
    let again = principal::request_link(
        &s.bob.endpoint,
        &s.b,
        s.space,
        s.id,
        rtk_bridges::identity::Account {
            user: "other".into(),
            ..account()
        },
    )
    .await
    .unwrap();
    let answer = until(&s.bob.endpoint, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        principal::challenge_answer(&s.bob.endpoint, s.space, s.member.principal, again)
            .await
            .unwrap()
    })
    .await;
    assert!(matches!(answer,Err(at) if at>s.bob.endpoint.now()));
    assert_eq!(s.fake.count(), before + 1);
    let attempt = |code: String, channel: CeremonyChannel| {
        let confirmation = confirmation(&s, &proposal, channel);
        let (s, proposal) = (&s, &proposal);
        async move {
            let sent = principal::confirm_link(
                &s.bob.endpoint,
                &s.b,
                s.space,
                s.id,
                proposal.id,
                code,
                confirmation,
            )
            .await
            .unwrap();
            verdict(s, sent).await
        }
    };
    assert_eq!(
        attempt("not-the-code".into(), CeremonyChannel::SeparateDevice).await,
        Some(Outcome::PolicyDenied),
        "a wrong code"
    );
    assert_eq!(
        attempt(code.clone(), CeremonyChannel::SharedShell).await,
        Some(Outcome::SeparationRequired),
        "a shell on the same host is not a separate device"
    );
    assert!(
        s.bridge
            .identities()
            .linked(&account())
            .await
            .unwrap()
            .is_none()
    );
    // The code lapses after five minutes.
    s.pass_time(&clock, DurationMs::from_mins(10)).await;
    assert_eq!(
        attempt(code, CeremonyChannel::SeparateDevice).await,
        Some(Outcome::PolicyDenied),
        "a lapsed code"
    );
    assert!(
        s.bridge
            .identities()
            .linked(&account())
            .await
            .unwrap()
            .is_none(),
        "nothing linked"
    );
}

#[test]
fn a_typed_operation_from_a_linked_account_runs_only_after_its_principal_confirms_it_once() {
    world::on_large_stack(a_typed_operation_from_a_linked_account_journey);
}
async fn a_typed_operation_from_a_linked_account_journey() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    link_bob(&s).await;
    let bridge = s.member.principal;
    let store_dir = tempfile::tempdir().unwrap();
    let store = rtk_bridges::store::BridgeStore::new(
        rtk_store::EndpointStore::open(store_dir.path().join("principal.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let command = s.slack_command("U-bob", "/deploy", "prod").await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
        .await
        .unwrap();
    let proposals = until(&s.bob.endpoint, || async {
        let held = principal::operation_proposals(&s.bob.endpoint, &store, s.space, bridge)
            .await
            .unwrap();
        (!held.is_empty()).then_some(held)
    })
    .await;
    assert_eq!(proposals.len(), 1, "only the linked account's command");
    let (proposal, operation) = &proposals[0];
    assert_eq!(operation.name, "deploy");
    assert_eq!(operation.args["text"], "prod");
    // A shell on the same host does not confirm it, and the refusal spends nothing.
    let refused = principal::confirm_operation(
        &s.bob.endpoint,
        &s.b,
        &store,
        s.space,
        bridge,
        proposal.id,
        Some(&confirmation(&s, proposal, CeremonyChannel::SharedShell)),
        s.bob.endpoint.now(),
    )
    .await;
    assert_eq!(
        refused.err().map(|e| e.0),
        Some(Outcome::SeparationRequired)
    );
    let confirmed = principal::confirm_operation(
        &s.bob.endpoint,
        &s.b,
        &store,
        s.space,
        bridge,
        proposal.id,
        Some(&confirmation(&s, proposal, CeremonyChannel::SeparateDevice)),
        s.bob.endpoint.now(),
    )
    .await
    .unwrap();
    assert_eq!(confirmed.principal(), s.bob.principal);
    assert_eq!(confirmed.operation().name, "deploy");
    // It is Bob's to submit and nobody else's: the bridge's authority is never used.
    let capability = s
        .alice
        .endpoint
        .grant_capability(
            s.space,
            s.alice.endpoint.device_key(),
            [rtk_policy::Right::new("send").unwrap()].into(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let thread = s
        .alice
        .endpoint
        .space_info(s.space)
        .await
        .unwrap()
        .main_thread;
    let spec = rtk_sdk::RequestSpec {
        space: s.space,
        thread,
        op: "ignored".into(),
        args: Vec::new(),
        capability,
        deadline: s
            .alice
            .endpoint
            .now()
            .saturating_add(DurationMs::from_mins(5)),
        parent: None,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    };
    let elsewhere = confirmed.submit(&s.alice.endpoint, spec).await;
    assert_eq!(elsewhere.err().map(|e| e.0), Some(Outcome::PolicyDenied));
    // The proposal is spent.
    let again = principal::confirm_operation(
        &s.bob.endpoint,
        &s.b,
        &store,
        s.space,
        bridge,
        proposal.id,
        Some(&confirmation(&s, proposal, CeremonyChannel::SeparateDevice)),
        s.bob.endpoint.now(),
    )
    .await;
    assert_eq!(again.err().map(|e| e.0), Some(Outcome::NotFound));
}

/// An account linked to nobody has no one to confirm for it, so what it types goes to the approvers
/// the space's policy names (PRD §17.6, §6.9). Of two who confirm, the first in the space's order
/// runs it, as themselves; where the policy names nobody, it lapses.
#[test]
fn an_unlinked_accounts_operation_is_run_by_the_first_approver_who_confirms_it() {
    world::on_large_stack(an_unlinked_accounts_operation_journey);
}
async fn an_unlinked_accounts_operation_journey() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let bridge = s.member.principal;
    // Alice keeps every other right, and is no longer one the space names.
    s.grant(&s.alice, |rights| {
        rights.retain(|right| right.as_str() != "approval:sign");
    })
    .await;
    // The bridge asks whom its own view of the policy names, itself left out: like every member, it
    // holds the right.
    let named = [s.bob.principal, s.carol.principal].into();
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .approvers(s.space, vec![bridge])
            .await
            .is_ok_and(|held| held == named)
    })
    .await;
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let stores = dirs.each_ref().map(|dir| {
        rtk_bridges::store::BridgeStore::new(
            rtk_store::EndpointStore::open(dir.path().join("principal.db")).unwrap(),
            s.world.pki.pool.clone(),
        )
    });
    let command = s.slack_command("U-eve", "/deploy", "prod").await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
        .await
        .unwrap();
    let held = |member: &'static str| {
        let (who, store) = match member {
            "bob" => (&s.bob, &stores[0]),
            _ => (&s.carol, &stores[1]),
        };
        let s = &s;
        async move {
            until(&who.endpoint, || async {
                principal::operation_proposals(&who.endpoint, store, s.space, bridge)
                    .await
                    .unwrap()
                    .into_iter()
                    .next()
            })
            .await
        }
    };
    let ((bobs, operation), (carols, _)) = (held("bob").await, held("carol").await);
    assert_eq!(
        (operation.name.as_str(), &operation.args["text"]),
        ("deploy", &"prod".into())
    );
    assert_eq!(bobs.id, carols.id, "one operation, asked of each");
    // Each reads it as their own decision, and whose words it was.
    for (proposal, member) in [(&bobs, &s.bob), (&carols, &s.carol)] {
        assert_eq!(proposal.principal, member.principal);
        let shown = rtk_bridges::identity::render(proposal).unwrap();
        assert!(shown.contains(&member.principal.to_string()), "{shown}");
        assert!(
            shown.contains("bridge-asserted: slack:team/U-eve"),
            "{shown}"
        );
        // The words of the platform come last, and behind the line that says whose they are.
        let (said, typed) = shown
            .split_once("none of it speaks for Ratatoskr.\n")
            .unwrap();
        assert!(!said.contains("prod"), "{shown}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(typed).unwrap(),
            operation.args
        );
    }
    assert!(
        principal::operation_proposals(&s.alice.endpoint, &stores[0], s.space, bridge)
            .await
            .unwrap()
            .is_empty(),
        "nobody the policy does not name is asked"
    );
    // What Bob's device signed says nothing of Carol's decision.
    let crossed = principal::confirm_operation(
        &s.carol.endpoint,
        &s.c,
        &stores[1],
        s.space,
        bridge,
        carols.id,
        Some(&world::confirmation_of(
            &s.bob,
            &bobs,
            CeremonyChannel::SeparateDevice,
        )),
        s.carol.endpoint.now(),
    )
    .await;
    assert!(crossed.is_err());
    // Both confirm at once.
    let confirm = |member: &'static str| {
        let (who, client, store, proposal) = match member {
            "bob" => (&s.bob, &s.b, &stores[0], &bobs),
            _ => (&s.carol, &s.c, &stores[1], &carols),
        };
        let space = s.space;
        async move {
            let signed = world::confirmation_of(who, proposal, CeremonyChannel::SeparateDevice);
            principal::confirm_operation(
                &who.endpoint,
                client,
                store,
                space,
                bridge,
                proposal.id,
                Some(&signed),
                who.endpoint.now(),
            )
            .await
        }
    };
    let (bob, carol) = tokio::join!(confirm("bob"), confirm("carol"));
    let (won, lost, winner) = match (bob, carol) {
        (Ok(won), Err(lost)) => (won, lost, s.bob.principal),
        (Err(lost), Ok(won)) => (won, lost, s.carol.principal),
        (bob, carol) => panic!(
            "one of the two runs it: {:?} {:?}",
            bob.err().map(|error| error.0),
            carol.err().map(|error| error.0)
        ),
    };
    assert_eq!(won.principal(), winner, "as themselves");
    assert!(matches!(lost.0, Outcome::PolicyDenied | Outcome::NotFound));
    for member in ["bob", "carol"] {
        let again = confirm(member).await;
        assert_eq!(again.err().map(|error| error.0), Some(Outcome::NotFound));
    }

    // Where the policy names nobody, it lapses: the words are in the space and nothing is asked.
    for member in [&s.bob, &s.carol] {
        s.grant(member, |rights| {
            rights.retain(|right| right.as_str() != "approval:sign");
        })
        .await;
    }
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .approvers(s.space, vec![bridge])
            .await
            .is_ok_and(|named| named.is_empty())
    })
    .await;
    let command = s.slack_command("U-eve", "/deploy", "staging").await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
        .await
        .unwrap();
    s.bridged_messages_count(2).await;
    s.says(&s.bob, &s.b, "still here").await;
    for (member, store) in [(&s.bob, &stores[0]), (&s.carol, &stores[1])] {
        let held = principal::operation_proposals(&member.endpoint, store, s.space, bridge)
            .await
            .unwrap();
        assert!(held.is_empty());
    }
}

/// A bridge that stops after it asked and before it knows that it did asks again. Two approvers who
/// confirm all they are shown then still run one operation.
#[test]
fn an_operation_asked_again_after_a_stop_still_runs_once() {
    world::on_large_stack(an_operation_asked_again_journey);
}
async fn an_operation_asked_again_journey() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let bridge = s.member.principal;
    // Slack delivers the command again, byte for byte.
    let command = s.slack_command("U-eve", "/deploy", "prod").await;
    let again = s.slack_command("U-eve", "/deploy", "prod").await;
    assert_eq!(command.event_id(), again.event_id());
    rtk_env::failpoints::set("bridge.operation.said", rtk_env::failpoints::Action::Error);
    let stopped = s
        .bridge
        .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
        .await;
    rtk_env::failpoints::remove("bridge.operation.said");
    assert!(stopped.is_err());
    s.bridge
        .ingest_event(&registration, Inbound::Event(again), &NoFiles, &*s.m)
        .await
        .unwrap();
    let mut ran = Vec::new();
    for (who, client) in [(&s.bob, &s.b), (&s.carol, &s.c)] {
        // Both times the bridge asked have reached this member.
        until(&who.endpoint, || async {
            let said = rtk_bridges::dialogue::read_all(&who.endpoint, s.space, rtk_types::Seq(0))
                .await
                .unwrap();
            let asked = said
                .iter()
                .filter(|(_, dialogue)| {
                    matches!(
                        dialogue,
                        Some(rtk_bridges::dialogue::Dialogue::OperationProposal { .. })
                    )
                })
                .count();
            (asked == 2).then_some(())
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let store = rtk_bridges::store::BridgeStore::new(
            rtk_store::EndpointStore::open(dir.path().join("principal.db")).unwrap(),
            s.world.pki.pool.clone(),
        );
        let shown = principal::operation_proposals(&who.endpoint, &store, s.space, bridge)
            .await
            .unwrap();
        for (proposal, _) in shown {
            let signed = world::confirmation_of(who, &proposal, CeremonyChannel::SeparateDevice);
            if let Ok(confirmed) = principal::confirm_operation(
                &who.endpoint,
                client,
                &store,
                s.space,
                bridge,
                proposal.id,
                Some(&signed),
                who.endpoint.now(),
            )
            .await
            {
                ran.push(confirmed.principal());
            }
        }
    }
    assert_eq!(ran, [s.bob.principal], "whoever confirmed first, once");
}

/// The bridge says whom the policy names, and the member's own view of the policy decides; and once
/// somebody took an operation, burning what they said does not offer it to the others again.
#[test]
fn neither_a_bridges_word_nor_a_burn_reopens_an_operation() {
    world::on_large_stack(neither_reopens_journey);
}
async fn neither_reopens_journey() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let bridge = s.member.principal;
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let stores = dirs.each_ref().map(|dir| {
        rtk_bridges::store::BridgeStore::new(
            rtk_store::EndpointStore::open(dir.path().join("principal.db")).unwrap(),
            s.world.pki.pool.clone(),
        )
    });
    let types = async |text: &str| {
        let command = s.slack_command("U-eve", "/deploy", text).await;
        s.bridge
            .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
            .await
            .unwrap();
    };
    let waiting = async |who: &sdk::Member, store| {
        principal::operation_proposals(&who.endpoint, store, s.space, bridge)
            .await
            .unwrap()
    };
    types("first").await;
    let bobs = until(&s.bob.endpoint, || async {
        waiting(&s.bob, &stores[0]).await.pop()
    })
    .await
    .0;
    until(&s.carol.endpoint, || async {
        waiting(&s.carol, &stores[1]).await.pop()
    })
    .await;
    let signed = world::confirmation_of(&s.bob, &bobs, CeremonyChannel::SeparateDevice);
    principal::confirm_operation(
        &s.bob.endpoint,
        &s.b,
        &stores[0],
        s.space,
        bridge,
        bobs.id,
        Some(&signed),
        s.bob.endpoint.now(),
    )
    .await
    .unwrap();
    // Alice burns what Bob said when he took it.
    let said = until(&s.alice.endpoint, || async {
        rtk_bridges::dialogue::read_all(&s.alice.endpoint, s.space, rtk_types::Seq(0))
            .await
            .unwrap()
            .into_iter()
            .find(|(_, dialogue)| {
                matches!(
                    dialogue,
                    Some(rtk_bridges::dialogue::Dialogue::OperationTaken { .. })
                )
            })
    })
    .await
    .0
    .message;
    s.grant(&s.alice, |rights| {
        rights.insert(rtk_policy::Right::new("burn").unwrap());
    })
    .await;
    let request = s.alice.endpoint.request_burn(said).await.unwrap();
    s.a.burn(request).await.unwrap();
    s.c.synchronize_burns().await.unwrap();
    assert_eq!(
        s.carol
            .endpoint
            .message_facts(said)
            .await
            .unwrap_err()
            .to_string(),
        rtk_sdk::SdkError::Outcome(Outcome::TargetBurned).to_string()
    );
    assert!(waiting(&s.carol, &stores[1]).await.is_empty());

    // Carol is asked while the policy names her, and not once it stopped.
    types("second").await;
    until(&s.carol.endpoint, || async {
        waiting(&s.carol, &stores[1]).await.pop()
    })
    .await;
    s.grant(&s.carol, |rights| {
        rights.retain(|right| right.as_str() != "approval:sign");
    })
    .await;
    assert!(waiting(&s.carol, &stores[1]).await.is_empty());
}

/// Strangers can type without end; what waits for the approvers has a limit, for one account and for
/// all of them together. What goes past it lapses, and a decision makes room.
#[test]
fn strangers_cannot_flood_the_approvers() {
    world::on_large_stack(strangers_cannot_flood_journey);
}
async fn strangers_cannot_flood_journey() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let dir = tempfile::tempdir().unwrap();
    let store = rtk_bridges::store::BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("principal.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let types = async |user: &str, text: &str| {
        let command = s.slack_command(user, "/deploy", text).await;
        s.bridge
            .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
            .await
            .unwrap();
    };
    let waiting = async || {
        principal::operation_proposals(&s.bob.endpoint, &store, s.space, s.member.principal)
            .await
            .unwrap()
    };
    let mut expected = 0;
    for user in 0..6 {
        for n in 0..4 {
            types(&format!("U-{user}"), &format!("{user}.{n}")).await;
        }
        expected = usize::min(expected + 3, 16);
        s.bridged_messages_count((user + 1) * 4).await;
        until(&s.bob.endpoint, || async {
            (waiting().await.len() >= expected).then_some(())
        })
        .await;
        s.says(&s.carol, &s.c, "still here").await;
        assert_eq!(waiting().await.len(), expected, "after user {user}");
    }
    // Bob takes one, and the next one typed is asked.
    let (first, _) = waiting().await.remove(0);
    let signed = world::confirmation_of(&s.bob, &first, CeremonyChannel::SeparateDevice);
    principal::confirm_operation(
        &s.bob.endpoint,
        &s.b,
        &store,
        s.space,
        s.member.principal,
        first.id,
        Some(&signed),
        s.bob.endpoint.now(),
    )
    .await
    .unwrap();
    until(&s.member.endpoint, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        types(
            "U-late",
            &format!("{}", s.member.endpoint.now().as_millis()),
        )
        .await;
        let asked = waiting().await.iter().any(|(proposal, _)| {
            rtk_bridges::identity::render(proposal)
                .unwrap()
                .contains("U-late")
        });
        asked.then_some(())
    })
    .await;
}

/// More dialogue than any one read returns: records of other attachments, from other members.
async fn crowd(s: &Scenario) {
    for n in 0..260u32 {
        rtk_bridges::dialogue::send(
            &s.alice.endpoint,
            &s.a,
            s.space,
            &rtk_bridges::dialogue::Dialogue::LinkRequest {
                registration: rtk_types::RegistrationId::from_bytes([0xEE; 16]),
                account: rtk_bridges::identity::Account {
                    platform: Platform::Slack,
                    workspace: "team".into(),
                    user: format!("U-{n}"),
                },
            },
        )
        .await
        .unwrap();
    }
}

#[test]
fn linking_and_confirming_keep_working_after_more_than_a_page_of_dialogue() {
    world::on_large_stack(
        linking_and_confirming_keep_working_after_more_than_a_page_of_dialogue_journey,
    );
}
async fn linking_and_confirming_keep_working_after_more_than_a_page_of_dialogue_journey() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    crowd(&s).await;
    // The challenge, the verdict and the proposal are all found past the first 256 records.
    link_bob(&s).await;
    let store_dir = tempfile::tempdir().unwrap();
    let store = rtk_bridges::store::BridgeStore::new(
        rtk_store::EndpointStore::open(store_dir.path().join("principal.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let command = s.slack_command("U-bob", "/deploy", "prod").await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
        .await
        .unwrap();
    let proposals = until(&s.bob.endpoint, || async {
        let held =
            principal::operation_proposals(&s.bob.endpoint, &store, s.space, s.member.principal)
                .await
                .unwrap();
        (!held.is_empty()).then_some(held)
    })
    .await;
    let (proposal, _) = &proposals[0];
    let confirmed = principal::confirm_operation(
        &s.bob.endpoint,
        &s.b,
        &store,
        s.space,
        s.member.principal,
        proposal.id,
        Some(&confirmation(&s, proposal, CeremonyChannel::SeparateDevice)),
        s.bob.endpoint.now(),
    )
    .await
    .unwrap();
    assert_eq!(confirmed.operation().name, "deploy");
}

#[test]
fn a_direct_post_is_remembered_after_its_grant_expires() {
    world::on_large_stack(direct_post_recovery);
}

async fn direct_post_recovery() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(Arc::new(clock.clone())).await;
    let registration = s.adopted().await;
    let asked = principal::request_link(&s.bob.endpoint, &s.b, s.space, s.id, account())
        .await
        .unwrap();
    until(&s.member.endpoint, || async {
        s.member.endpoint.message_facts(asked).await.ok()
    })
    .await;
    rtk_env::failpoints::set(
        "bridge.outbound.submitted",
        rtk_env::failpoints::Action::Error,
    );
    let planned = s.bridge.serve_dialogue(&registration).await;
    rtk_env::failpoints::remove("bridge.outbound.submitted");
    assert_eq!(planned.unwrap().deferred, Some(Outcome::JournalUnavailable));
    assert_eq!(s.fake.count(), 0);
    s.pass_time(&clock, DurationMs::from_mins(61)).await;
    let released = s.bridge.serve_dialogue(&registration).await.unwrap();
    assert!(released.deferred.is_some());
    assert_eq!(s.fake.count(), 0);
    rtk_env::failpoints::set("bridge.direct.accepted", rtk_env::failpoints::Action::Error);
    let stopped = s.bridge.serve_dialogue(&registration).await;
    rtk_env::failpoints::remove("bridge.direct.accepted");
    assert_eq!(stopped.unwrap().deferred, Some(Outcome::JournalUnavailable));
    assert_eq!(s.fake.count(), 1);
    s.pass_time(&clock, DurationMs::from_mins(31)).await;
    let cut = "bridge.link.prompted";
    rtk_env::failpoints::set(cut, rtk_env::failpoints::Action::Error);
    let prompted = s.bridge.serve_dialogue(&registration).await;
    rtk_env::failpoints::remove(cut);
    assert_eq!(
        prompted.unwrap().deferred,
        Some(Outcome::JournalUnavailable)
    );
    let resumed = s.bridge.serve_dialogue(&registration).await.unwrap();
    assert!(resumed.refused.is_empty());
    assert!(resumed.deferred.is_none());
    until(&s.bob.endpoint, || async {
        principal::challenge(&s.bob.endpoint, s.space, s.member.principal, asked)
            .await
            .unwrap()
    })
    .await;
    let replies = world::bridge_replies(&s, &s.bob.endpoint, asked).await;
    let prompts = replies.iter().filter(|reply| {
        matches!(
            reply,
            rtk_bridges::dialogue::Dialogue::LinkChallenge { request, .. } if *request == asked
        )
    });
    assert_eq!(prompts.count(), 1);
    assert_eq!(s.fake.count(), 1);
}
