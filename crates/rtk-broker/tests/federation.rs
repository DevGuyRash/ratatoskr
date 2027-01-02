//! Federation (§18.1, §18.6, §18.7, §6.4): brokers of two orgs peer over mutual TLS through
//! pinned broker keys, CA and org roots; a space with members homed on both carries messages
//! both ways through its one sequencer; a handle resolves through the KT of the peer hosting
//! its domain, by exact match; a revocation crosses a link ahead of queued traffic, takes
//! effect at the peer and reaches it after a partition; route headers stop loops and spent
//! hops and every message ID is processed once; and a child request whose parent another
//! broker sequenced needs the parent's signed receipt. Every scenario runs on SQLite and on
//! PostgreSQL, over real TLS 1.3 on loopback.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::peers::{FakePeer, PeerCa, Site, peer_tls, upgrades, wait_peered};
use common::*;
use futures::FutureExt;
use rtk_broker::SpacePolicy;
use rtk_broker::federation::{MAX_HOPS, Origin, Peer, PeerMessage, Route};
use rtk_broker::succession::{AdministratorVote, Plan};
use rtk_broker::wire::{
    Accepted, AuthorityAck, ChildSend, GrantFence, IdentityLog, IdentityLogRead, IdentityReceipt,
    IdentitySubmit, JoinCardRead, JoinEvidence, KtPublication, KtPublish, KtPublished,
    OrgRootSubmit, ParentProof, PeerDirectoryRead, PeerDirectoryResult, PolicyChange,
    PostModeration, RevokeSubmit, SecretRevocationAck, SpaceCreate, SpaceCreated, WebhookDeclare,
};
use rtk_crypto::{KeyClass, OsRng, SigningKey, VerifyingKey};
use rtk_proto::{
    AuthorityEvent, BrokerId, ControllerStatement, ControllerStatementBody, Cursor, CursorRead,
    Frame, Overloaded, Refused, RevocationId, RevocationTarget, Scope, SendAccepted, SessionId,
    SessionResume, Signed, SignedControllerStatement, StateChange,
};
use rtk_types::{EffectClass, Generation, OrgId, Outcome, RegistrationId, Seq, SpaceId};

on_both! {
    peered_brokers_carry_a_cross_org_space_both_ways => cross_org_space;
    a_partners_sleeping_device_is_pinged_by_its_home => partner_ping;
    the_side_without_a_quorum_issues_no_claims_and_grants => side_without_quorum;
    handles_resolve_through_the_hosting_peers_kt_by_exact_match => handle_resolution;
    an_ambiguous_handle_route_is_not_an_unknown_name => ambiguous_handle;
    journal_reads_charge_the_home_that_signed_the_admission => journal_share;
    two_pinned_homes_answer_questions_but_only_one_gets_the_introduction => two_homes;
    an_introduction_reaches_its_recipient_at_the_peer_that_homes_it => introduction_across;
    an_endpoint_asks_each_sequencer_about_its_own_spaces => endpoint_questions;
    revocations_take_effect_at_peers_and_survive_a_partition => revocation_propagation;
    route_headers_stop_loops_and_each_message_id_counts_once => routing;
    a_forwarding_broker_carries_a_space_between_brokers_that_do_not_peer => relayed_space;
    a_fail_closed_intermediary_refuses_writes_but_relays_recovery_reads => fail_closed_relay;
    a_fail_closed_intermediary_drops_unsolicited_deliveries => fail_closed_deliveries;
    a_forwarding_broker_keeps_the_route_rules => relay_routes;
    a_cross_broker_child_needs_its_parents_signed_receipt => cross_broker_ancestry;
    broker_processes_federate_from_their_configuration => configured_processes;
    the_peer_listener_bounds_its_connections => peer_listener_bound;
    the_dialer_retries_when_the_peer_withholds_hello => dial_hello_deadline;
    a_peer_upgrade_timeout_releases_its_socket_and_admission => peer_upgrade_deadline;
    a_question_a_peer_leaves_unanswered_ends_with_its_link => unanswered_question;
    the_end_of_a_replaced_link_ends_no_question_on_the_new_one => question_after_replacement;
    a_revocation_that_cannot_be_queued_resets_the_link_and_is_replayed => priority_lane_full;
    a_peers_revocation_applies_with_an_expired_credential => expired_credential;
    a_member_homed_at_a_peer_reads_a_principals_journal_at_the_spaces_sequencer => member_journal_reads;
    a_member_reads_a_journal_homed_at_neither_its_broker_nor_the_spaces_sequencer => member_journal_reads_across_three_brokers;
    a_peer_reads_a_homed_journal_only_for_a_space_its_device_consented_to_join => journal_reads_need_a_consent_to_the_space;
    a_member_reads_the_journal_of_a_principal_lost_before_it_used_the_space => member_reads_before_first_use;
    an_admission_checks_consent_and_audience_before_installing_entitlement => admission_boundaries;
    rotation_preserves_journal_access_before_the_first_member_read => journal_access_after_rotation;
    a_real_admission_outlives_its_join_consents_expiry => journal_access_after_consent_expiry;
    captured_admission_artifacts_grant_no_access_to_an_unrelated_peer => captured_admission;
    a_local_legacy_wire_add_cannot_turn_a_captured_invitation_into_journal_access => local_captured_invitation;
    an_unproved_leaf_cannot_keep_another_devices_journal_entitlement => local_unproved_leaf;
    enrollment_probation_reaches_the_remote_sequencer => principal_probation;
    peering_requires_fresh_independently_witnessed_kt => witnessed_trust;
    a_broker_that_restarts_with_an_old_head_reads_the_peers_log => old_head_renewed;
    a_peer_cannot_carry_traffic_until_its_revocations_are_replayed => replay_gate;
    sender_resume_checks_the_position_and_journal_hash => sender_resume;
    two_brokers_with_blocked_writes_reset_within_the_write_deadline => blocked_writes;
    external_binding_revocations_are_scoped_and_replayed => external_binding;
    secret_revocations_are_journaled_for_members_of_the_space_alone => secret_entitlement;
    a_secrets_revocation_stays_at_the_broker_of_its_space => secret_stays_home;
    a_space_is_not_missing_while_a_peer_that_may_have_it_is_away => partner_away;
    a_peer_that_does_not_answer_tells_no_private_space_from_a_missing_one => silent_partner;
    a_peer_that_lost_a_space_is_asked_where_it_is_again => partner_restored;
    the_time_tells_no_private_space_at_a_peer_from_a_missing_one => partners_distance;
    a_commit_is_judged_when_the_partner_has_answered => judged_after_the_answer;
    a_space_goes_on_while_a_partner_is_asked_about_an_addition => space_goes_on;
    remote_receipts_need_one_matching_confirmation => receipt_confirmation;
    a_refused_space_keeps_no_receipt_from_another => receipts_beside_a_refusal;
    journals_a_peer_does_not_send_leave_room_to_look_for_a_space => room_beside_journals;
    a_member_reads_a_journal_that_a_slow_partner_keeps => slow_partner_journal;
    a_real_partner_tells_no_private_space_from_a_missing_one => real_partner;
    a_partners_member_declares_the_webhooks_its_own_endpoint_serves => partner_declares;
    a_members_own_broker_runs_its_webhooks_of_a_partners_space => partner_hooks;
    the_next_answer_tells_no_private_space_from_a_missing_one => next_answer;
    a_removed_device_goes_on_at_once => removed_goes_on;
    answers_that_wait_for_a_device_are_bounded => answers_bounded;
    a_partner_in_doubt_says_so_of_a_listed_space => doubt_about_listed;
    a_late_request_of_an_earlier_session_ends_no_later_one => late_request;
    a_late_request_of_an_ended_session_shuts_no_later_one_out => late_after_the_end;
    overlapping_links_end_only_the_old_sessions => overlap;
    two_routes_share_one_device_session => two_routes;
    a_new_session_over_another_route_replaces_the_old_one => another_route;
    reader_an_older_request_over_another_route_tells_the_home => reader_silent_end;
    reader_the_same_session_over_another_route_ends_nothing => reader_silent_end_control;
    reader_a_renewed_credential_over_another_route_is_a_passing_refusal => reader_renewed;
    reader_a_renewed_credential_over_the_same_route_is_served => reader_renewed_control;
    two_routes_end_before_a_late_lookup_returns => late_lookup;
    a_broker_in_the_middle_passes_nothing_on_for_an_ended_session => ended_in_the_middle;
    additions_leave_room_for_other_requests_at_a_partner => room_beside_additions;
    an_addition_waits_for_a_partner_that_does_not_answer => addition_without_an_answer;
    an_addition_is_made_when_the_partner_is_back => addition_when_back;
    a_broker_in_trouble_does_not_deny_a_device => trouble_is_no_denial;
    an_upgraded_membership_is_judged_when_the_partner_has_answered => upgrade_after_the_answer;
    the_time_of_a_resume_tells_no_space_at_a_peer => resumes_distance;
    a_mixed_resume_requires_confirmation_from_each_partner => mixed_resume;
    the_time_tells_no_space_while_a_peer_says_nothing => silences_distance;
    a_partner_in_doubt_about_somebody_tells_them_of_no_private_space => partner_in_doubt;
    a_silent_partner_delays_no_space_at_another => silent_beside_another;
    a_visible_remote_read_can_outlast_discovery => visible_remote_read;
    receipts_for_a_private_space_at_a_peer_find_nothing => receipts_nowhere;
    many_spaces_at_a_stopped_partner_hold_up_no_message_at_home => many_spaces_away;
    a_silent_peer_holds_up_no_other_request_and_no_delivery => silent_peer;
    a_resume_honors_the_longest_partner_delay_in_either_order => longest_delay;
    two_silent_partners_leave_room_for_home_delivery => two_silent_partners;
    a_silent_peer_does_not_hold_a_home_send_in_the_same_https_batch => silent_https;
    a_commit_that_waits_for_a_silent_home_holds_up_no_other_space => silent_home;
    what_a_silent_peer_leaves_open_leaves_room_for_others => room_beside_the_silent;
    requests_for_one_space_at_a_peer_keep_their_order => order_at_a_peer;
    a_message_or_commit_a_peer_does_not_answer_for_is_not_refused => unanswered_send;
    a_peers_device_waits_while_its_orgs_root_is_unsure => unsure_root;
}

/// PRD §18.6: replay completion, rather than elapsed storage time, gates peer readiness.
mod a_large_snapshot_is_backpressured_and_resumed {
    #[tokio::test]
    async fn sqlite() {
        if let Some(env) = super::Env::new(super::Backend::Sqlite).await {
            rtk_testkit::with_paused_time(rtk_testkit::boxed(|| super::large_snapshot(env))).await;
        }
    }

    #[tokio::test]
    async fn postgres() {
        if let Some(env) = super::Env::new(super::Backend::Postgres).await {
            rtk_testkit::with_paused_time(rtk_testkit::boxed(|| super::large_snapshot(env))).await;
        }
    }
}

/// PRD §18.6: a real peer must apply the complete journal before becoming ready.
mod real_brokers_replay_a_thousand_revocations {
    #[tokio::test]
    async fn sqlite() {
        if let Some(env) = super::Env::new(super::Backend::Sqlite).await {
            super::real_snapshot(env).await;
        }
    }

    #[tokio::test]
    async fn postgres() {
        if let Some(env) = super::Env::new(super::Backend::Postgres).await {
            super::real_snapshot(env).await;
        }
    }
}

// The priority probe controls Tokio time while still using real stores and TLS sockets.
mod revocations_cross_a_saturated_link_ahead_of_queued_traffic {
    #[tokio::test]
    async fn sqlite() {
        if let Some(env) = super::Env::new(super::Backend::Sqlite).await {
            super::revocation_priority(env).await;
        }
    }

    #[tokio::test]
    async fn postgres() {
        if let Some(env) = super::Env::new(super::Backend::Postgres).await {
            super::revocation_priority(env).await;
        }
    }
}

/// §7.11: a member has a secret's revocation journaled in its space, by the broker as every
/// deployment runs it; nobody outside the space has one journaled there.
async fn secret_entitlement(env: Env) {
    let broker = env.start(Start::default()).await;
    let (owner, stranger) = (env.org.identity(), env.org.identity());
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut outside = Client::connect(broker.addr, &env.ca, &stranger).await;
    let target = RevocationTarget::Secret {
        space: create_space(&mut client).await,
        handle: rtk_types::SecretHandleId::from_bytes(random16()),
    };
    let request = || RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: target.clone(),
        compromised_since: None,
        requested_at: now(),
    };
    // An answer of its own: the asker's departure ended there what it gave.
    let reply = outside.call(&request()).await;
    assert_eq!(
        open_or_refusal::<SecretRevocationAck>(&reply).unwrap(),
        SecretRevocationAck::NoneOfYours
    );
    assert!(
        !broker
            .running
            .authority()
            .revoked(target.clone())
            .await
            .unwrap()
    );
    let reply = client.call(&request()).await;
    assert!(matches!(
        open_or_refusal::<SecretRevocationAck>(&reply).unwrap(),
        SecretRevocationAck::Committed { position } if position > 0
    ));
    assert!(broker.running.authority().revoked(target).await.unwrap());
    client.close().await;
    outside.close().await;
    broker.stop().await;
}

/// §7.11, §18.6: a peer without a member never gets a secret revocation
/// in its own authority journal, including when its link comes back.
async fn secret_stays_home(env: Env) {
    let mut pair = Pair::new(&env).await;
    let owner = pair.b_org.identity();
    let mut client = Client::connect(pair.b.addr, &env.ca, &owner).await;
    let secret = RevocationTarget::Secret {
        space: create_space(&mut client).await,
        handle: rtk_types::SecretHandleId::from_bytes(random16()),
    };
    let revoke = |target| RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target,
        compromised_since: None,
        requested_at: now(),
    };
    open_or_refusal::<SecretRevocationAck>(&client.call(&revoke(secret.clone())).await).unwrap();
    // What follows it on the same link arrives, so the link stood.
    let binding = |byte| RevocationTarget::ExternalBinding {
        principal: owner.principal,
        key: rtk_proto::ControllerKeyId::from_bytes([byte; 32]),
    };
    let arrives = async |pair: &Pair, target: RevocationTarget| {
        tokio::time::timeout(WAIT, async {
            while !pair
                .a
                .running
                .authority()
                .revoked(target.clone())
                .await
                .unwrap()
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a later revocation crosses the link");
        assert!(
            !pair
                .a
                .running
                .authority()
                .revoked(secret.clone())
                .await
                .unwrap(),
            "the secret's revocation stays where its space is"
        );
    };
    open_or_refusal::<AuthorityAck>(&client.call(&revoke(binding(1))).await).unwrap();
    arrives(&pair, binding(1)).await;
    client.close().await;
    // A link that starts again replays the journal without it.
    pair.a.stop().await;
    pair.a = pair
        .a_site
        .start(
            &env,
            vec![pair.b_site.as_peer(&pair.ca)],
            Pair::options(&env, &pair.b_org),
        )
        .await;
    let mut client = Client::connect(pair.b.addr, &env.ca, &owner).await;
    open_or_refusal::<AuthorityAck>(&client.call(&revoke(binding(2))).await).unwrap();
    arrives(&pair, binding(2)).await;
    client.close().await;
    pair.stop().await;
}

async fn external_binding(env: Env) {
    let mut pair = Pair::new(&env).await;
    let owner = pair.b_org.identity();
    let other = pair.b_org.identity();
    let mut client = Client::connect(pair.b.addr, &env.ca, &owner).await;
    let target = RevocationTarget::ExternalBinding {
        principal: owner.principal,
        key: rtk_proto::ControllerKeyId::from_bytes(rtk_crypto::sha256(&random16())),
    };
    let submit = |target| RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target,
        compromised_since: None,
        requested_at: now(),
    };
    let wrong = RevocationTarget::ExternalBinding {
        principal: other.principal,
        key: rtk_proto::ControllerKeyId::from_bytes(rtk_crypto::sha256(&random16())),
    };
    assert_eq!(
        refused(&client.call(&submit(wrong.clone())).await),
        Outcome::PolicyDenied
    );
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&client.call(&submit(target.clone())).await)
        .unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while !pair
        .a
        .running
        .authority()
        .revoked(target.clone())
        .await
        .unwrap()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "binding revocation propagates"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !pair
            .a
            .running
            .authority()
            .revoked(wrong.clone())
            .await
            .unwrap()
    );
    client.close().await;
    pair.a.stop().await;
    pair.a_site.stores.primary = Stores::named(&env, "binding-backup").await.primary;
    pair.a = pair
        .a_site
        .start(
            &env,
            vec![pair.b_site.as_peer(&pair.ca)],
            Pair::options(&env, &pair.b_org),
        )
        .await;
    assert!(
        pair.a
            .running
            .authority()
            .revoked(target.clone())
            .await
            .unwrap(),
        "the authority journal reconstructs the binding revocation"
    );
    wait_peered(&pair.a, pair.b_site.id()).await;
    assert!(!pair.a.running.authority().revoked(wrong).await.unwrap());
    pair.stop().await;
}

async fn replay_gate(env: Env) {
    let ca = PeerCa::new();
    let foreign = Org::new(false);
    let site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let peer = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [foreign.id].into(),
        kt: peer_kt([foreign.id]),
        handle_domains: Default::default(),
    };
    let broker = site
        .start(
            &env,
            vec![peer],
            Start {
                trust: Some(vec![env.org.anchor.clone(), foreign.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let mut fake = FakePeer::connect_unsynced(&site, &ca, &cert, key.clone()).await;
    // Finish receiving this broker's snapshot but withhold our own completion marker.
    assert!(fake.recv(Duration::from_millis(50)).await.is_none());
    assert!(!broker.running.peered(fake.id));
    fake.send(&PeerMessage::Lookup {
        id: 123,
        identifier: rtk_kt::LookupIdentifier::Principal(foreign.identity().principal),
    })
    .await;
    assert!(
        fake.recv(WAIT).await.is_none(),
        "ordinary traffic before catch-up resets the link"
    );
    drop(fake);
    let mut fake = FakePeer::connect_unsynced(&site, &ca, &cert, key).await;
    assert!(fake.recv(Duration::from_millis(50)).await.is_none());
    fake.send(&PeerMessage::AuthoritySynced).await;
    // This broker's snapshot may take longer than that, and its end is answered in `recv`.
    let peer = fake.id;
    tokio::select! {
        () = wait_peered(&broker, peer) => {}
        got = fake.recv(WAIT) => panic!("no traffic before the link is up: {}", got.is_some()),
    }
    fake.send(&PeerMessage::Lookup {
        id: 124,
        identifier: rtk_kt::LookupIdentifier::Principal(foreign.identity().principal),
    })
    .await;
    assert!(matches!(
        fake.recv(WAIT).await,
        Some(PeerMessage::Found {
            id: 124,
            response: None
        })
    ));
    // Even a fully synchronized partner with a valid authority statement
    // cannot poll a node's enrollment queue. Only cluster members can.
    fake.send(&PeerMessage::EnrollmentPoll {
        id: 125,
        exchange: Box::new(rtk_broker::wire::EnrollmentExchange {
            access: env
                .org
                .authority_access(env.org.identity().principal, now()),
            answers: Vec::new(),
        }),
        limit: 1,
    })
    .await;
    assert!(fake.recv(WAIT).await.is_none());
    assert!(!broker.running.peered(peer));
    drop(fake);
    broker.stop().await;
}

async fn witnessed_trust(env: Env) {
    use rtk_types::HasOutcome;
    let ca = PeerCa::new();
    let other = Org::new(false);
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", other.id, "b.example").await;
    let a_pin = a_site.as_peer(&ca);
    let b_pin = b_site.as_peer(&ca);
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
        ..Start::default()
    };
    let settings = |peer| rtk_broker::federation::FederationSettings {
        listen: a_site.address(),
        identity: a_site.cert.identity(),
        peers: vec![peer],
    };
    let mut missing = b_pin.clone();
    missing.kt.clear();
    let error = env
        .try_start_with(
            &a_site.stores,
            a_site.seed,
            options(),
            Some(settings(missing)),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.outcome(),
        Outcome::PolicyInputStale,
        "pinned broker keys alone are insufficient"
    );
    let mut forged = b_pin.clone();
    let input = forged.kt.get_mut(&other.id).unwrap();
    input.checkpoint =
        rtk_kt::CheckpointNote::sign(input.checkpoint.head().clone(), &log_key(8)).unwrap();
    let error = env
        .try_start_with(
            &a_site.stores,
            a_site.seed,
            options(),
            Some(settings(forged)),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome(), Outcome::SignatureInvalid);
    let mut uncosigned = b_pin.clone();
    let input = uncosigned.kt.get_mut(&other.id).unwrap();
    input.checkpoint =
        rtk_kt::CheckpointNote::sign(input.checkpoint.head().clone(), &log_key(7)).unwrap();
    let error = env
        .try_start_with(
            &a_site.stores,
            a_site.seed,
            options(),
            Some(settings(uncosigned)),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.outcome(),
        Outcome::PolicyInputStale,
        "actual witness cosignatures are required"
    );

    let a = a_site.start(&env, vec![b_pin.clone()], options()).await;
    let b = b_site.start(&env, vec![a_pin.clone()], options()).await;
    wait_peered(&a, b_site.id()).await;
    wait_peered(&b, a_site.id()).await;
    clock.advance(rtk_types::DurationMs::from_millis(
        rtk_types::defaults::KT_MAX_STALENESS.as_millis() + 1_001,
    ));
    assert!(
        !a.running.peered(b_site.id()),
        "an established transport cannot outlive its KT evidence"
    );
    assert!(!b.running.peered(a_site.id()));
    let at = rtk_env::Clock::now(&*clock);
    a.running
        .peer_checkpoint(
            b_site.id(),
            other.id,
            refresh_peer_note(&b_pin.kt[&other.id].checkpoint, at),
        )
        .await
        .unwrap();
    b.running
        .peer_checkpoint(
            a_site.id(),
            env.org.id,
            refresh_peer_note(&a_pin.kt[&env.org.id].checkpoint, at),
        )
        .await
        .unwrap();
    wait_peered(&a, b_site.id()).await;
    wait_peered(&b, a_site.id()).await;
    a.stop().await;
    b.stop().await;
}

async fn principal_probation(env: Env) {
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let issuer_id = pair.b_org.identity();
    let mut issuer = Client::connect(pair.b.addr, &env.ca, &issuer_id).await;
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(
        &issuer
            .call(&pair.b_org.principal_status(bob_id.principal, 1, true))
            .await,
    )
    .unwrap();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let mut policy = rtk_broker::SpacePolicy::new_private(alice_id.principal);
    policy.generation = rtk_types::Generation(2);
    policy
        .roles
        .get_mut("owner")
        .unwrap()
        .insert(rtk_policy::Right::new("wake:multicast").unwrap());
    policy
        .assignments
        .insert(bob_id.principal, ["owner".to_owned()].into());
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(
        &alice
            .call(&rtk_broker::wire::PolicyChange { space, policy })
            .await,
    )
    .unwrap();
    let spec = Spec {
        policy_generation: rtk_types::Generation(2),
        ..Spec::text().wake(
            rtk_types::WakeLevel::Normal,
            [alice_id.principal, bob_id.principal],
        )
    };
    let accepted: SendAccepted = open_or_refusal(
        &bob.call(&message(&bob_id, space, 1, &spec, b"no multicast"))
            .await,
    )
    .unwrap();
    assert_eq!(
        accepted.wake,
        Some(Outcome::WakeDenied {
            reason: Some(rtk_types::WakeReason::NoRight)
        })
    );
    use rtk_retention::audit::{AuditKind, AuditSubject};
    let events = pair.a.audited(space).await;
    assert!(
        events
            .iter()
            .any(|event| event.kind == AuditKind::WakeDenied
                && event.subject
                    == AuditSubject::Message(accepted.annotation.statement.message_ref()))
    );
    assert!(
        events
            .iter()
            .any(|event| event.kind == AuditKind::PolicyChanged)
    );
    assert!(
        !events
            .iter()
            .any(|event| event.kind == AuditKind::RoleChanged)
    );
    bob.close().await;
    alice.close().await;
    issuer.close().await;
    pair.stop().await;
}

/// Two brokers: A (the world's, homing `env.org`, hosting `a.example`) and B (homing its own
/// org, hosting `b.example`), each pinning the other and both org roots.
struct Pair {
    ca: PeerCa,
    a_site: Site,
    b_site: Site,
    b_org: Org,
    a: TestBroker,
    b: TestBroker,
}

impl Pair {
    async fn new(env: &Env) -> Self {
        let ca = PeerCa::new();
        let b_org = Org::new(false);
        let a_site = Site::main(env, &ca, "a.peers.test", env.org.id, "a.example");
        let b_site = Site::other(env, &ca, "b.peers.test", b_org.id, "b.example").await;
        let a = a_site
            .start(env, vec![b_site.as_peer(&ca)], Self::options(env, &b_org))
            .await;
        let b = b_site
            .start(env, vec![a_site.as_peer(&ca)], Self::options(env, &b_org))
            .await;
        wait_peered(&a, b_site.id()).await;
        wait_peered(&b, a_site.id()).await;
        Self {
            ca,
            a_site,
            b_site,
            b_org,
            a,
            b,
        }
    }

    fn options(env: &Env, b_org: &Org) -> Start {
        Start {
            trust: Some(vec![env.org.anchor.clone(), b_org.anchor.clone()]),
            ..Start::default()
        }
    }

    async fn stop(self) {
        self.a.stop().await;
        self.b.stop().await;
    }
}

/// What `client` hears of `space` when it reads it, resumes it, writes to it and asks for its card.
async fn hears(client: &mut Client, space: SpaceId) -> Vec<Outcome> {
    let sent = message(&client.id, space, 0, &Spec::text(), b"anybody there?");
    let frames = [
        Frame::wrap(0, &read(space)).unwrap(),
        Frame::wrap(
            0,
            &SessionResume {
                cursors: vec![Cursor {
                    space,
                    after: Seq(0),
                }],
            },
        )
        .unwrap(),
        Frame::wrap(0, &sent).unwrap(),
        Frame::wrap(0, &JoinCardRead { space }).unwrap(),
    ];
    let mut heard = Vec::new();
    for frame in frames {
        let frame = client.corr_frame(frame);
        heard.push(refused(&client.call_frame(frame).await));
    }
    heard
}

fn read(space: SpaceId) -> CursorRead {
    CursorRead {
        space,
        after: Seq(0),
        max: 10,
    }
}

/// A peer that is away may be the one that has a space (§18.1). Until it can be asked, nobody hears
/// that such a space does not exist, and a private one of this broker is answered alike (§13.9).
async fn partner_away(env: Env) {
    let pair = Pair::new(&env).await;
    let (carol_id, bob_id) = (pair.b_org.identity(), pair.b_org.identity());
    let mut carol = Client::connect(pair.b.addr, &env.ca, &carol_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let private = create_space(&mut carol).await;
    let missing = SpaceId::from_bytes(random16());
    for space in [private, missing] {
        assert_eq!(hears(&mut bob, space).await, vec![Outcome::NotFound; 4]);
    }

    pair.a.stop().await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while pair.b.running.peered(pair.a_site.id()) {
        assert!(tokio::time::Instant::now() < deadline, "the link went down");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for space in [private, missing] {
        let heard = hears(&mut bob, space).await;
        assert_eq!(heard, vec![Outcome::TargetUnavailable; 4]);
    }
    // A member at home knows the space, and is told what is not in it.
    let moderation = PostModeration {
        post: send_text(&mut carol, private, 0, b"at home")
            .await
            .annotation
            .statement
            .message_ref(),
        hidden: true,
    };
    let answer = carol.call(&moderation).await;
    assert_eq!(refused(&answer), Outcome::NotFound);

    let a = pair
        .a_site
        .start(
            &env,
            vec![pair.b_site.as_peer(&pair.ca)],
            Pair::options(&env, &pair.b_org),
        )
        .await;
    wait_peered(&pair.b, pair.a_site.id()).await;
    for space in [private, missing] {
        assert_eq!(hears(&mut bob, space).await, vec![Outcome::NotFound; 4]);
    }
    carol.close().await;
    bob.close().await;
    a.stop().await;
    pair.b.stop().await;
}

/// A peer comes back with a store from before a space existed. Whoever is in that space hears that it is
/// missing, as of one that never was: that is how their device notices the loss.
async fn partner_restored(env: Env) {
    let mut pair = Pair::new(&env).await;
    let (alice_id, bob_id) = (env.org.identity(), pair.b_org.identity());
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    send_text(&mut bob, space, 1, b"B knows the way").await;
    alice.close().await;
    pair.a.stop().await;
    bob.ended(WAIT).await;

    pair.a_site.stores = Stores::named(&env, "a-older").await;
    let peers = vec![pair.b_site.as_peer(&pair.ca)];
    let options = Pair::options(&env, &pair.b_org);
    let a = pair.a_site.start(&env, peers, options).await;
    wait_peered(&pair.b, pair.a_site.id()).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    // The first request finds out that the way is wrong.
    let first = refused(&bob.call(&read(space)).await);
    assert_eq!(first, Outcome::TargetUnavailable);
    assert_eq!(hears(&mut bob, space).await, vec![Outcome::NotFound; 4]);
    bob.close().await;
    a.stop().await;
    pair.b.stop().await;
}

/// Play a peer that has the private spaces `there`, and whose every answer takes `away`. It says that it
/// has no other space, or says nothing.
async fn refuse_from_afar(fake: &mut FakePeer, away: Duration, there: &[SpaceId], denies: bool) {
    let mut due = std::collections::VecDeque::new();
    loop {
        let next = due.front().map(|(at, _)| *at);
        let message = tokio::select! {
            () = tokio::time::sleep_until(next.unwrap_or_else(tokio::time::Instant::now)), if next.is_some() => {
                let (_, answer) = due.pop_front().unwrap();
                fake.send(&answer).await;
                continue;
            }
            message = fake.recv(WAIT) => message,
        };
        let answer = match message {
            Some(PeerMessage::Locate { id, space, .. }) => {
                let relays = there.contains(&space).then_some(0);
                if relays.is_none() && !denies {
                    continue;
                }
                PeerMessage::Located { id, relays }
            }
            Some(PeerMessage::Request { id, frame, .. }) => {
                let outcome = Outcome::NotFound;
                PeerMessage::Response {
                    id,
                    frames: vec![Frame::wrap(frame.corr, &Refused { outcome }).unwrap()],
                }
            }
            _ => continue,
        };
        due.push_back((tokio::time::Instant::now() + away, answer));
    }
}

/// A peer can answer the outer request without confirming its cursor.
async fn mixed_resume(env: Env) {
    let org = Org::new(false);
    let (_, broker, mut fake) = with_fake_peer(&env, &org, None).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let home = create_space(&mut owner).await;
    let away = Cursor {
        space: SpaceId::from_bytes(random16()),
        after: Seq(0),
    };
    let delay = rtk_types::DurationMs::from_millis(3123);
    let story = async {
        let both = SessionResume {
            cursors: vec![
                Cursor {
                    space: home,
                    after: Seq(0),
                },
                away,
            ],
        };
        for _ in 0..2 {
            assert_eq!(
                refused(&owner.call(&both).await),
                Outcome::TargetUnavailable
            );
        }
        assert_eq!(retry_after(&owner.call(&both).await), Some(delay));
        resume(&mut owner, away.space, 0).await;
    };
    let replies = async {
        let mut attempt = 0;
        loop {
            match fake.recv(WAIT).await.expect("partner link stays open") {
                PeerMessage::Locate { id, space, .. } => {
                    fake.send(&PeerMessage::Located {
                        id,
                        relays: (space == away.space).then_some(0),
                    })
                    .await;
                }
                PeerMessage::Request { id, frame, .. } => {
                    assert_eq!(frame.open::<SessionResume>().unwrap().cursors, [away]);
                    let accepted = Accepted {
                        seq: None,
                        data: None,
                    };
                    let frames = match attempt {
                        0 => vec![],
                        1 => vec![Frame::wrap(frame.corr + 1, &accepted).unwrap()],
                        2 => vec![
                            Frame::wrap(frame.corr, &Overloaded { retry_after: delay }).unwrap(),
                        ],
                        3 => vec![Frame::wrap(frame.corr, &accepted).unwrap()],
                        _ => panic!("unexpected extra request"),
                    };
                    attempt += 1;
                    fake.send(&PeerMessage::Response { id, frames }).await;
                }
                _ => {}
            }
        }
    };
    tokio::select! {
        () = story => {}
        () = replies => unreachable!(),
    }
    owner.close().await;
    drop(fake);
    broker.stop().await;
}

/// A partially successful resume must be retried individually. Neither the
/// response nor its timing distinguishes private and missing spaces (§13.9).
async fn resumes_distance(env: Env) {
    const AWAY: Duration = Duration::from_millis(120);
    let f_org = Org::new(false);
    // The final batch crosses the 32-space boundary. Give the fixture
    // room to create those spaces before measuring resume responses.
    let mut options = Start::default();
    options.rates.space_creation.count = 33;
    let (_, a, mut fake) = with_fake_peer_options(&env, &f_org, None, options).await;
    let mut carol = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let own = create_space(&mut bob).await;
    let mut here = Vec::new();
    for _ in 0..33 {
        here.push(create_space(&mut carol).await);
    }
    let some = || -> Vec<_> { (0..33).map(|_| SpaceId::from_bytes(random16())).collect() };
    let (there, missing) = (some(), some());
    let asks = async {
        let mut apart = Vec::new();
        for count in [1, 20, 33] {
            let mut took = [Vec::new(), Vec::new(), Vec::new()];
            for _ in 0..5 {
                for (spaces, took) in [&here, &there, &missing].into_iter().zip(&mut took) {
                    let named = [own].into_iter().chain(spaces[..count].iter().copied());
                    let cursors = named
                        .map(|space| Cursor {
                            space,
                            after: Seq(0),
                        })
                        .collect();
                    let began = std::time::Instant::now();
                    let answer = bob.call(&SessionResume { cursors }).await;
                    assert_eq!(refused(&answer), Outcome::TargetUnavailable);
                    took.push(began.elapsed());
                }
            }
            let medians = took.map(|mut all| {
                all.sort();
                all[all.len() / 2]
            });
            let most = *medians.iter().max().unwrap() - *medians.iter().min().unwrap();
            apart.push((most, count, medians));
        }
        apart
    };
    let apart = tokio::select! {
        apart = asks => apart,
        () = refuse_from_afar(&mut fake, AWAY, &there, true) => unreachable!(),
    };
    for (most, _, _) in &apart {
        assert!(*most < AWAY / 2, "here, there, missing: {apart:?}");
    }
    carol.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// The same for a read while a peer does not say of a space that it has none, so that the server waits for
/// it as long as it may.
async fn silences_distance(env: Env) {
    const AWAY: Duration = Duration::from_millis(50);
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let mut carol = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let here = create_space(&mut carol).await;
    let there = [SpaceId::from_bytes(random16())];
    let asks = async {
        let mut took = Vec::new();
        for space in [here, there[0], SpaceId::from_bytes(random16())] {
            let began = std::time::Instant::now();
            assert_eq!(
                refused(&bob.call(&read(space)).await),
                Outcome::TargetUnavailable
            );
            took.push(began.elapsed());
        }
        took
    };
    let took = tokio::select! {
        took = asks => took,
        () = refuse_from_afar(&mut fake, AWAY, &there, false) => unreachable!(),
    };
    let apart = *took.iter().max().unwrap() - *took.iter().min().unwrap();
    assert!(apart < AWAY, "here, there, missing: {took:?}");
    carol.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// A server that does not serve a partner's people for now, because their org's root is declared stolen or
/// because it is closed after a restore, tells those who are not in a space of it only what it says of a
/// missing one (§13.9). A member hears that it may not be reached.
async fn partner_in_doubt(env: Env) {
    let pair = Pair::new(&env).await;
    let ids: [Identity; 3] = std::array::from_fn(|_| pair.b_org.identity());
    let mut alice = Client::connect(pair.a.addr, &env.ca, &env.org.identity()).await;
    let mut carol = Client::connect(pair.b.addr, &env.ca, &ids[0]).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &ids[1]).await;
    let there = create_space(&mut alice).await;
    add_members(&mut alice, there, 0, &[&ids[2]]).await;
    let spaces = [
        there,
        create_space(&mut carol).await,
        SpaceId::from_bytes(random16()),
    ];

    let declared = Signed::sign(
        rtk_identity::RootCompromiseStatement {
            org: pair.b_org.id,
            root: pair.b_org.root.verifying_key(),
            compromised_since: rtk_types::Timestamp::UNIX_EPOCH,
        },
        &pair.b_org.root,
    );
    let statement = rtk_identity::OrgRootStatement::Compromise(declared.unwrap());
    let told = alice.call(&OrgRootSubmit { statement }).await;
    let _: AuthorityAck = open_or_refusal(&told).unwrap();
    for space in spaces {
        assert_eq!(hears(&mut bob, space).await, vec![Outcome::NotFound; 4]);
    }
    let mut dave = Client::connect(pair.b.addr, &env.ca, &ids[2]).await;
    let answer = dave.call(&read(there)).await;
    assert_eq!(refused(&answer), Outcome::TargetUnavailable);

    alice.close().await;
    pair.a.stop().await;
    let closed = Start {
        witnessed: Some(missing_revocation(env.org.identity().principal)),
        ..Pair::options(&env, &pair.b_org)
    };
    let peers = vec![pair.b_site.as_peer(&pair.ca)];
    let a = pair.a_site.start(&env, peers, closed).await;
    assert_eq!(a.mode, rtk_broker::ServingMode::FailClosed);
    wait_peered(&pair.b, pair.a_site.id()).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &ids[1]).await;
    for space in spaces {
        assert_eq!(hears(&mut bob, space).await, vec![Outcome::NotFound; 4]);
    }
    for client in [carol, bob, dave] {
        client.close().await;
    }
    a.stop().await;
    pair.b.stop().await;
}

/// A progress report releases only the privacy deadline for this question.
async fn visible_remote_read(env: Env) {
    let org = Org::new(false);
    let (_, broker, mut peer) = with_fake_peer(&env, &org, None).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = SpaceId::from_bytes(random16());
    let query = read(space);
    let answer = async {
        loop {
            match peer.recv(WAIT).await.unwrap() {
                PeerMessage::Locate { id, .. } => {
                    peer.send(&PeerMessage::Located {
                        id,
                        relays: Some(0),
                    })
                    .await;
                }
                PeerMessage::Request { id, frame, .. } => {
                    peer.send(&PeerMessage::Visible { id }).await;
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    let end = rtk_proto::CursorEnd {
                        space,
                        through: Seq(7),
                        e1_available: None,
                    };
                    let frames = vec![Frame::wrap(frame.corr, &end).unwrap()];
                    peer.send(&PeerMessage::Response { id, frames }).await;
                    break;
                }
                _ => {}
            }
        }
    };
    let (reply, ()) = tokio::join!(reader.call(&query), answer);
    assert_eq!(
        reply.open::<rtk_proto::CursorEnd>().unwrap().through,
        Seq(7)
    );
    // No marker for this second request, even though the route is cached.
    let hidden = tokio::time::timeout(PROMPT, reader.call(&query))
        .await
        .unwrap();
    assert_eq!(refused(&hidden), Outcome::TargetUnavailable);
    reader.close().await;
    drop(peer);
    broker.stop().await;
}

/// The server that has a space says so at once. The others, which may say nothing, are not waited for.
async fn silent_beside_another(env: Env) {
    let ca = PeerCa::new();
    let (b_org, f_org) = (Org::new(false), Org::new(false));
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", b_org.id, "b.example").await;
    let key = FakePeer::key_below(b_site.id());
    let cert = ca.issue("f.peers.test");
    let silent = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [f_org.id].into(),
        kt: peer_kt([f_org.id]),
        handle_domains: BTreeSet::new(),
    };
    let trust = [&env.org, &b_org, &f_org].map(|org| org.anchor.clone());
    let options = || Start {
        trust: Some(trust.to_vec()),
        ..Start::default()
    };
    let a = a_site
        .start(&env, vec![b_site.as_peer(&ca)], options())
        .await;
    let b = b_site
        .start(&env, vec![a_site.as_peer(&ca), silent], options())
        .await;
    let mut fake = FakePeer::connect(&b_site, &ca, &cert, key, None).await;
    wait_peered(&b, a_site.id()).await;
    wait_peered(&b, fake.id).await;

    let bob_id = b_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut alice).await;
    let through = Seq(add_members(&mut alice, space, 0, &[&bob_id]).await);
    let story = async {
        let began = std::time::Instant::now();
        let answer = bob
            .call(&CursorRead {
                after: through,
                ..read(space)
            })
            .await;
        let end = answer.open::<rtk_proto::CursorEnd>().unwrap();
        assert_eq!((end.space, end.through), (space, through));
        assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());
        // The real sequencer knows Bob is a member. A missing record in
        // this space cannot be at the other, silent peer.
        let absent = IdentityLogRead {
            principal: env.org.identity().principal,
            after: 0,
            authority: None,
            space: Some(space),
            org: Some(env.org.id),
        };
        assert_eq!(refused(&bob.call(&absent).await), Outcome::NotFound);
    };
    tokio::select! {
        () = story => {}
        () = refuse_from_afar(&mut fake, Duration::ZERO, &[], false) => {}
    }

    // The first read established the route. Now fill a whole partner's
    // allowance with distinct spaces, all actually forwarded before the probe.
    let seen = tokio::sync::watch::Sender::new(0);
    let saturated = async {
        occupy(&mut bob, 64).await;
        reaches(&seen, 64).await;
        let excess = occupy(&mut bob, 1).await[0];
        let published =
            tokio::time::timeout(PROMPT, send_text(&mut bob, space, 1, b"another peer"))
                .await
                .expect("a second partner still has room");
        resume(&mut alice, space, 0).await;
        let delivered = items_through(&mut alice, published.annotation.statement.seq.0, WAIT).await;
        let item = delivered.last().unwrap();
        assert_eq!(item.body().unwrap(), b"another peer");
        let retry = bob
            .response(excess)
            .await
            .unwrap()
            .open::<Overloaded>()
            .unwrap();
        assert_eq!(
            retry.retry_after.as_millis(),
            rtk_broker::config::Limits::default().retry_after_ms
        );
        assert_eq!(*seen.borrow(), 64);
    };
    tokio::select! {
        () = saturated => {}
        () = answer_no_request(&mut fake, space, &seen) => {}
    }
    alice.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
    b.stop().await;
}

/// A server that only took receipts for a private space at a peer would tell that the space exists.
async fn receipts_nowhere(env: Env) {
    let pair = Pair::new(&env).await;
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let there = create_space(&mut alice).await;
    let posted = send_text(&mut alice, there, 0, b"private").await;
    let known = posted.annotation.statement.message_ref();
    for space in [there, SpaceId::from_bytes(random16())] {
        let receipt = rtk_proto::Receipt::new(
            rtk_proto::ReceiptKind::DeliveredToEndpoint,
            rtk_proto::ReceiptSubject::Message(rtk_types::MessageRef { space, ..known }),
            rtk_proto::Issuer::Device(bob_id.device),
            now(),
        );
        let receipts = rtk_proto::Receipts {
            receipts: vec![Signed::sign(receipt.unwrap(), &bob_id.key).unwrap()],
        };
        let answer = bob.call(&receipts).await;
        assert_eq!(refused(&answer), Outcome::NotFound);
    }
    alice.close().await;
    bob.close().await;
    pair.stop().await;
}

/// The answer of a partner's server, signed with its `key`, that it knows whoever it was asked about.
fn vouched(key: &SigningKey, question: PeerMessage) -> PeerMessage {
    let PeerMessage::ValidateAdmission {
        id,
        certificate,
        permission,
    } = question
    else {
        panic!("asked about an addition, not {question:?}");
    };
    let validated = rtk_broker::identity_admission::ValidatedAdmission {
        home_nonce: Some(*certificate.statement.device.as_bytes()),
        certificate: *certificate,
        permission: *permission,
    };
    PeerMessage::AdmissionValidated {
        id,
        validation: Some(Box::new(Signed::sign(validated, key).unwrap())),
    }
}

async fn asked_about_an_addition(fake: &mut FakePeer) -> PeerMessage {
    loop {
        let message = fake.recv(WAIT).await.expect("a question");
        if matches!(message, PeerMessage::ValidateAdmission { .. }) {
            return message;
        }
    }
}

/// What a commit rests on may end while a partner is asked about somebody it adds: a device is removed, or
/// the right to add runs out. It is judged with what holds afterwards.
async fn judged_after_the_answer(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let key = fake.key.clone();
    let (alice_id, dave_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut dave = Client::connect(a.addr, &env.ca, &dave_id).await;
    for removed in [true, false] {
        let eve_id = f_org.identity();
        let space = create_space(&mut alice).await;
        let adds: &[&Identity] = if removed {
            &[&dave_id, &eve_id]
        } else {
            &[&eve_id]
        };
        let mut adding = commit(&alice_id, space, 0, Generation(1), adds, &[]);
        permit(&mut adding, adds, space, site.id());
        if !removed {
            adding.rests_on = Some(rtk_broker::wire::CommitBasis {
                after: Seq(0),
                until: Some(now().saturating_add(rtk_types::DurationMs::from_millis(700))),
            });
        }
        let adding = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
        let sent = alice.send_frames(vec![adding.clone()]).await;
        let question = asked_about_an_addition(&mut fake).await;
        if removed {
            let gone = dave.call(&remove_device(&dave_id, dave_id.device)).await;
            open_or_refusal::<IdentityReceipt>(&gone).unwrap();
        } else {
            tokio::time::sleep(Duration::from_millis(900)).await;
        }
        fake.send(&vouched(&key, question)).await;
        let answer = alice.response(sent[0]).await.unwrap();
        let expected = if removed {
            Outcome::NotAdmitted
        } else {
            Outcome::EpochStale
        };
        assert_eq!(refused(&answer), expected);
    }

    // A trusted home can sign for a device under somebody else's principal,
    // but cannot supply its opening. Neither a missing nor a mismatched opening
    // consumes the commit. The same admission can still succeed after a retry.
    let eve = f_org.identity();
    let space = create_space(&mut alice).await;
    let mut adding = commit(&alice_id, space, 0, Generation(1), &[&eve], &[]);
    permit(&mut adding, &[&eve], space, site.id());
    for (nonce, expected) in [
        (None, Outcome::PolicyInputStale),
        (Some(random16()), Outcome::SignatureInvalid),
    ] {
        let frame = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
        let sent = alice.send_frames(vec![frame]).await;
        let question = asked_about_an_addition(&mut fake).await;
        let mut response = vouched(&key, question);
        let PeerMessage::AdmissionValidated {
            validation: Some(answer),
            ..
        } = &mut response
        else {
            unreachable!()
        };
        let mut claim = answer.statement.clone();
        claim.home_nonce = nonce;
        **answer = Signed::sign(claim, &key).unwrap();
        fake.send(&response).await;
        assert_eq!(refused(&alice.response(sent[0]).await.unwrap()), expected);
    }

    // One that was taken is answered the same again, also when the partner is gone.
    let frame = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
    let sent = alice.send_frames(vec![frame]).await;
    let question = asked_about_an_addition(&mut fake).await;
    fake.send(&vouched(&key, question)).await;
    let first = alice.response(sent[0]).await.unwrap();
    let first = open_or_refusal::<SendAccepted>(&first).unwrap();
    // A connected but silent home must not delay the durable acknowledgement or
    // a definitive local refusal. Keep it connected without answering anything.
    let again = tokio::time::timeout(PROMPT, alice.call(&adding))
        .await
        .unwrap();
    assert_eq!(
        open_or_refusal::<SendAccepted>(&again).unwrap().annotation,
        first.annotation
    );
    let mut stale = commit(&alice_id, space, 0, Generation(1), &[&eve], &[]);
    permit(&mut stale, &[&eve], space, site.id());
    let refused_here = tokio::time::timeout(PROMPT, alice.call(&stale))
        .await
        .unwrap();
    assert_eq!(refused(&refused_here), Outcome::EpochStale);
    let from = fake.id;
    drop(fake);
    let deadline = tokio::time::Instant::now() + WAIT;
    while a.running.peered(from) {
        assert!(tokio::time::Instant::now() < deadline, "the link went down");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let again = alice.call(&adding).await;
    let again = open_or_refusal::<SendAccepted>(&again).unwrap();
    assert_eq!(
        again.annotation.statement.seq,
        first.annotation.statement.seq
    );
    alice.close().await;
    a.stop().await;
}

/// While a partner is asked whether somebody may be added, the space does what else it is asked for, so
/// its other members read, send and connect.
async fn space_goes_on(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(a.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let eve_id = f_org.identity();
    let mut adding = commit(&alice_id, space, 1, Generation(1), &[&eve_id], &[]);
    permit(&mut adding, &[&eve_id], space, site.id());
    let adding = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
    let sent = alice.send_frames(vec![adding]).await;
    let question = asked_about_an_addition(&mut fake).await;

    let began = std::time::Instant::now();
    send_text(&mut bob, space, 1, b"meanwhile").await;
    bob.close().await;
    let mut bob = Client::connect(a.addr, &env.ca, &bob_id).await;
    resume(&mut bob, space, 0).await;
    let own = create_space(&mut bob).await;
    send_text(&mut bob, own, 0, b"to a space of his own").await;
    assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());

    let key = fake.key.clone();
    fake.send(&vouched(&key, question)).await;
    let answer = alice.response(sent[0]).await.unwrap();
    open_or_refusal::<SendAccepted>(&answer).unwrap();
    alice.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// `id`'s receipt for the message `known`, as if it stood in `space`.
fn receipt_in(
    id: &Identity,
    space: SpaceId,
    known: rtk_types::MessageRef,
) -> Signed<rtk_proto::Receipt> {
    let receipt = rtk_proto::Receipt::new(
        rtk_proto::ReceiptKind::DeliveredToEndpoint,
        rtk_proto::ReceiptSubject::Message(rtk_types::MessageRef { space, ..known }),
        rtk_proto::Issuer::Device(id.device),
        now(),
    );
    Signed::sign(receipt.unwrap(), &id.key).unwrap()
}

/// An outer peer response alone cannot retire a device's signed report (§9.2).
async fn receipt_confirmation(env: Env) {
    let org = Org::new(false);
    let (_, broker, mut fake) = with_fake_peer(&env, &org, None).await;
    let device = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &device).await;
    let home = create_space(&mut owner).await;
    let sent = send_text(&mut owner, home, 0, b"read").await;
    let away = SpaceId::from_bytes(random16());
    let report = rtk_proto::Receipts {
        receipts: vec![receipt_in(
            &device,
            away,
            sent.annotation.statement.message_ref(),
        )],
    };
    let story = async {
        for _ in 0..5 {
            assert_eq!(
                refused(&owner.call(&report).await),
                Outcome::TargetUnavailable
            );
        }
        assert_eq!(refused(&owner.call(&report).await), Outcome::Malformed);
        open_or_refusal::<Accepted>(&owner.call(&report).await).unwrap();
    };
    let replies = async {
        let mut attempt = 0;
        loop {
            match fake.recv(WAIT).await.expect("partner link stays open") {
                PeerMessage::Locate { id, space, .. } => {
                    fake.send(&PeerMessage::Located {
                        id,
                        relays: (space == away).then_some(0),
                    })
                    .await;
                }
                PeerMessage::Request { id, frame, .. } => {
                    assert!(frame.is::<rtk_proto::Receipts>());
                    let accepted = Accepted {
                        seq: None,
                        data: None,
                    };
                    let corr = frame.corr;
                    let ok = Frame::wrap(corr, &accepted).unwrap();
                    let refusal = Refused {
                        outcome: Outcome::Malformed,
                    };
                    let frames = match attempt {
                        0 => vec![],
                        1 => vec![
                            Frame::wrap(corr, &rtk_proto::SessionClose { reason: None }).unwrap(),
                        ],
                        2 => vec![Frame::wrap(corr + 1, &accepted).unwrap()],
                        3 => vec![ok.clone(), ok],
                        4 => vec![Frame::wrap(corr + 1, &refusal).unwrap()],
                        5 => vec![Frame::wrap(corr, &refusal).unwrap()],
                        6 => vec![ok],
                        _ => panic!("unexpected extra request"),
                    };
                    attempt += 1;
                    fake.send(&PeerMessage::Response { id, frames }).await;
                }
                _ => {}
            }
        }
    };
    tokio::select! {
        () = story => {}
        () = replies => unreachable!(),
    }
    owner.close().await;
    drop(fake);
    broker.stop().await;
}

/// Receipts for several spaces go on to the others when one of them refuses.
async fn receipts_beside_a_refusal(env: Env) {
    let pair = Pair::new(&env).await;
    let (bob_id, carol_id) = (pair.b_org.identity(), pair.b_org.identity());
    let mut alice = Client::connect(pair.a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(pair.b.addr, &env.ca, &carol_id).await;
    let (home, _) = space_with(&mut carol, &mut [&mut bob]).await;
    // One that comes before the other space, and one after it.
    let mut refusing = Vec::new();
    for before in [true, false] {
        let space = loop {
            let space = SpaceId::from_bytes(random16());
            if (space < home) == before {
                break space;
            }
        };
        let create = SpaceCreate {
            space,
            epoch: 0,
            policy: rtk_broker::policy::SpacePolicy::new_private(alice.id.principal),
            retention: None,
        };
        open_or_refusal::<rtk_broker::wire::SpaceCreated>(&alice.call(&create).await).unwrap();
        refusing.push(create.space);
    }
    for refusing in refusing {
        let sent = send_text(&mut carol, home, 1, b"read this").await;
        let known = sent.annotation.statement.message_ref();
        items_through(&mut bob, known.seq.0, WAIT).await;
        carol.drain_unsolicited();
        let expected = receipt_in(&bob_id, home, known);
        let receipts = vec![receipt_in(&bob_id, refusing, known), expected.clone()];
        let answer = bob.call(&rtk_proto::Receipts { receipts }).await;
        assert_eq!(refused(&answer), Outcome::NotFound);
        loop {
            let frame = carol.next(WAIT).await.expect("the receipt arrives");
            if frame.is::<rtk_proto::Receipts>() {
                assert_eq!(
                    frame.open::<rtk_proto::Receipts>().unwrap().receipts,
                    [expected]
                );
                break;
            }
        }
    }
    for client in [alice, bob, carol] {
        client.close().await;
    }
    pair.stop().await;
}

/// Journals that a partner's server does not send leave room to look for a space, too.
async fn room_beside_journals(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let readers: Vec<Identity> = (0..4).map(|_| env.org.identity()).collect();
    let read_about: Vec<Identity> = (0..64).map(|_| f_org.identity()).collect();
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &readers.iter().collect::<Vec<_>>()).await;
    for (epoch, some) in (1..).zip(read_about.chunks(16)) {
        admit_at_peer(
            &mut alice,
            space,
            epoch,
            &some.iter().collect::<Vec<_>>(),
            site.id(),
            &mut fake,
        )
        .await;
    }
    let missing = SpaceId::from_bytes(random16());
    let seen = tokio::sync::watch::Sender::new(0);
    let story = async {
        let mut crowd = Vec::new();
        let mut sent = 0;
        let filling = std::time::Instant::now();
        for id in &readers {
            let mut client = Client::connect(a.addr, &env.ca, id).await;
            // Fill the link with unanswered reads, without requiring hundreds of
            // roster and admission checks to finish in one privacy window.
            for batch in read_about.chunks(8) {
                let mut frames = Vec::new();
                for about in batch {
                    let read = IdentityLogRead {
                        principal: about.principal,
                        after: 0,
                        authority: None,
                        space: Some(space),
                        org: Some(f_org.id),
                    };
                    frames.push(client.corr_frame(Frame::wrap(0, &read).unwrap()));
                }
                client.send_frames(frames).await;
                sent += batch.len();
                if sent <= 192 {
                    reaches(&seen, sent).await;
                }
            }
            crowd.push(client);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut dave = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
        let began = std::time::Instant::now();
        assert_eq!(refused(&dave.call(&read(missing)).await), Outcome::NotFound);
        assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());
        assert!(
            filling.elapsed() < WAIT,
            "the first journal could have timed out"
        );
        assert_eq!(*seen.borrow(), 192, "only discovery should have room");
        crowd.push(dave);
        for client in crowd {
            client.close().await;
        }
    };
    tokio::select! {
        () = story => {}
        () = answer_no_request(&mut fake, missing, &seen) => {}
    }
    alice.close().await;
    drop(fake);
    a.stop().await;
}

async fn private_handoffs(outsider: &mut Client, private: SpaceId) {
    let mut answers = Vec::new();
    for space in [private, SpaceId::from_bytes(random16())] {
        let started = std::time::Instant::now();
        let reply = outsider
            .call(&rtk_broker::wire::BridgeHandoffRead { space })
            .await;
        let elapsed = started.elapsed();
        assert_eq!(refused(&reply), Outcome::NotFound);
        assert!(
            (Duration::from_millis(800)..Duration::from_millis(1300)).contains(&elapsed),
            "{elapsed:?}"
        );
        answers.push(reply.body);
    }
    assert_eq!(answers[0], answers[1]);
}

/// A partner holds a miss of its own as well. The home server waits for that, so a private space there
/// is answered like a missing one (§13.9).
async fn real_partner(env: Env) {
    let pair = Pair::new(&env).await;
    let mut owner = Client::connect(pair.b.addr, &env.ca, &pair.b_org.identity()).await;
    let mut outsider = Client::connect(pair.a.addr, &env.ca, &env.org.identity()).await;
    let private = create_space(&mut owner).await;
    private_handoffs(&mut outsider, private).await;
    for space in [private, SpaceId::from_bytes(random16())] {
        let resume = SessionResume {
            cursors: vec![Cursor {
                space,
                after: Seq(0),
            }],
        };
        for request in [
            Frame::wrap(0, &read(space)).unwrap(),
            Frame::wrap(0, &JoinCardRead { space }).unwrap(),
            Frame::wrap(0, &resume).unwrap(),
        ] {
            let what = (space == private, request.op.clone());
            let request = outsider.corr_frame(request);
            let answer = outsider.call_frame(request).await;
            assert_eq!(refused(&answer), Outcome::NotFound, "{what:?}");
        }
    }
    owner.close().await;
    outsider.close().await;
    pair.a.stop().await;
    pair.b.stop().await;
}

/// A member's own endpoint serves an egress or ingest webhook, also in a space of a partner. The
/// partner's server records that it exists and whose it is (§17.3, §18.7).
async fn partner_declares(env: Env) {
    let pair = Pair::new(&env).await;
    let mut alice = Client::connect(pair.a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &pair.b_org.identity()).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let declared = |ingest| WebhookDeclare {
        space,
        registration: RegistrationId::from_bytes(random16()),
        ingest,
    };
    let answer = bob.call(&declared(false)).await;
    assert_eq!(refused(&answer), Outcome::PolicyDenied, "without the right");
    let mut policy = rtk_broker::SpacePolicy::new_private(alice.id.principal);
    policy.generation = Generation(2);
    for role in policy.roles.values_mut() {
        for right in [
            rtk_broker::policy::rights::WEBHOOK_EGRESS,
            rtk_broker::policy::rights::WEBHOOK_INGEST,
            rtk_broker::policy::rights::WEBHOOK_PING,
        ] {
            role.insert(rtk_policy::Right::new(right).unwrap());
        }
    }
    let changed = alice.call(&PolicyChange { space, policy }).await;
    assert!(!changed.is::<Refused>(), "{:?}", changed.open::<Refused>());
    for ingest in [false, true] {
        let answer = bob.call(&declared(ingest)).await;
        assert!(!answer.is::<Refused>(), "{:?}", answer.open::<Refused>());
    }
    alice.close().await;
    bob.close().await;
    pair.a.stop().await;
    pair.b.stop().await;
}

/// Pings, member delivery and hosted ingest for a space that a partner sequences are run by the member's
/// own broker, also after its restart. The sequencer learns that they exist and never where they go
/// (§17.3, §18.7). What it refuses or records ends them here.
async fn partner_hooks(env: Env) {
    use rtk_broker::wire::{
        IngestHook, IngestHookAction, IngestHookStatus, MemberHook, MemberHookAction,
        MemberHookStatus, OwnPings, OwnPingsResult, PingHook, PingHookAction, PingHookStatus,
        WebhookRemove, WebhookRemoved,
    };
    use rtk_webhooks::registration::State;
    let sink = rtk_testkit::WebhookSink::start(&env.ca).await;
    let network = rtk_net::Network::https(
        &[sink.url()],
        &[env.ca.cert_der().to_vec()],
        &[(
            sink.url().trim_end_matches("/hook").to_owned(),
            vec!["127.0.0.1".parse().unwrap()],
        )],
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let Pair {
        ca,
        a_site,
        b_site,
        b_org,
        a,
        b,
    } = Pair::new(&env).await;
    b.stop().await;
    let start_b = async || {
        let options = Start {
            member_network: Some(network.clone()),
            ..Pair::options(&env, &b_org)
        };
        let b = b_site.start(&env, vec![a_site.as_peer(&ca)], options).await;
        wait_peered(&a, b_site.id()).await;
        wait_peered(&b, a_site.id()).await;
        b
    };
    let b = start_b().await;
    let bob_id = b_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let expires = now().saturating_add(rtk_types::DurationMs::from_hours(1));
    let ping = RegistrationId::from_bytes(random16());
    let ask_ping = |action| PingHook { space, action };
    let declare_ping = |registration| {
        ask_ping(PingHookAction::Declare {
            registration,
            sink_url: sink.url(),
            expires,
            signing: Default::default(),
            kind: true,
            wake_granted: false,
        })
    };
    assert_eq!(
        refused(&bob.call(&declare_ping(ping)).await),
        Outcome::PolicyDenied,
        "the sequencer says that the right is missing"
    );
    let mut policy = rtk_broker::SpacePolicy::new_private(alice.id.principal);
    policy.generation = Generation(2);
    for role in policy.roles.values_mut() {
        for right in [
            rtk_broker::policy::rights::WEBHOOK_INGEST,
            rtk_broker::policy::rights::WEBHOOK_PING,
        ] {
            role.insert(rtk_policy::Right::new(right).unwrap());
        }
    }
    let changed = alice.call(&PolicyChange { space, policy }).await;
    assert!(!changed.is::<Refused>(), "{:?}", changed.open::<Refused>());

    let declared: PingHookStatus = open_or_refusal(&bob.call(&declare_ping(ping)).await).unwrap();
    let proof = declared.challenge.unwrap();
    sink.install_challenge(format!("/.well-known/ratatoskr-sink/{ping}"), proof.token);
    let verified: PingHookStatus =
        open_or_refusal(&bob.call(&ask_ping(PingHookAction::Verify(ping))).await).unwrap();
    assert_eq!(verified.state, State::Verified);
    let own: OwnPingsResult = open_or_refusal(&bob.call(&OwnPings { space }).await).unwrap();
    assert_eq!(own.registrations, [ping]);

    let ingest = RegistrationId::from_bytes(random16());
    let ask_ingest = |action| IngestHook { space, action };
    let hosted: IngestHookStatus = open_or_refusal(
        &bob.call(&ask_ingest(IngestHookAction::Declare {
            registration: ingest,
            published: None,
            sender: rtk_webhooks::ingest::Sender::from_capability(
                "rtk.cap.webhook.ingest.standard-webhooks-v1/1",
            )
            .unwrap(),
            origin: "https://localhost".into(),
            key: None,
            expires,
        }))
        .await,
    )
    .unwrap();
    let key = data_encoding::BASE64
        .decode(&hosted.secret.unwrap().as_bytes()[6..])
        .unwrap();
    bob.close().await;
    b.stop().await;
    let b = start_b().await;

    // The ping speaks of what was said while this member's broker was away.
    let sent = send_text(&mut alice, space, 1, b"heard of from afar").await;
    let told = sink.wait_for(1, Duration::from_secs(60)).await;
    let body: serde_json::Value = serde_json::from_slice(&told[0].body).unwrap();
    let seq = sent.annotation.statement.seq.0;
    assert_eq!(body["data"]["cursor"], seq, "{body}");

    let at = (now().as_millis() / 1000).to_string();
    let event = "the pump stopped";
    let tag = rtk_crypto::hmac_sha256(&key, format!("evt-1.{at}.{event}").as_bytes());
    let headers = [
        ("webhook-id", "evt-1".to_owned()),
        ("webhook-timestamp", at),
        (
            "webhook-signature",
            format!("v1,{}", data_encoding::BASE64.encode(&tag)),
        ),
    ];
    let https = Https::new(b.addr, &env.ca);
    let path = format!("/ratatoskr-ingest/{ingest}");
    let taken = https
        .request("POST", &path, event.as_bytes().to_vec(), &headers)
        .await;
    assert_eq!(taken.status, 200);
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let waiting: IngestHookStatus =
        open_or_refusal(&bob.call(&ask_ingest(IngestHookAction::Take(ingest))).await).unwrap();
    assert_eq!(waiting.event.unwrap().body, event.as_bytes());

    // Once removed at the sequencer, it is over here.
    let remove = WebhookRemove {
        space,
        registration: ping,
    };
    open_or_refusal::<WebhookRemoved>(&bob.call(&remove).await).unwrap();
    let ended: PingHookStatus =
        open_or_refusal(&bob.call(&ask_ping(PingHookAction::Inspect(ping))).await).unwrap();
    assert_eq!(ended.state, State::Removed);
    let own: OwnPingsResult = open_or_refusal(&bob.call(&OwnPings { space }).await).unwrap();
    assert_eq!(own.registrations, []);

    let ask_member = |action| MemberHook { space, action };
    let status: MemberHookStatus = open_or_refusal(
        &bob.call(&ask_member(MemberHookAction::Declare {
            sink_url: sink.url(),
            expires,
        }))
        .await,
    )
    .unwrap();
    let id = status.registration;
    sink.install_challenge(
        format!("/.well-known/ratatoskr-sink/{id}"),
        status.challenge.unwrap().token,
    );
    let verified: MemberHookStatus =
        open_or_refusal(&bob.call(&ask_member(MemberHookAction::Verify(id))).await).unwrap();
    assert_eq!(verified.state, State::Verified);
    let before = sink.deliveries().len();
    bob.close().await;
    let sent = send_text(&mut alice, space, 1, b"brought to the sink").await;
    let wanted = sent.annotation.statement.seq.0;
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut count = before;
        loop {
            count += 1;
            let all = sink.wait_for(count, Duration::from_secs(60)).await;
            let batch: rtk_proto::FrameBatch = rtk_codec::from_slice(&all[count - 1].body).unwrap();
            let items = batch.frames.iter().filter_map(Item::from_frame);
            for item in items {
                if item.seq() == wanted {
                    assert_eq!(item.body().unwrap(), b"brought to the sink");
                    return;
                }
            }
        }
    })
    .await
    .unwrap();

    alice.close().await;
    a.stop().await;
    b.stop().await;
    if env.backend == Backend::Sqlite {
        let place = sink.url();
        let holds = |name: &str| {
            let bytes = std::fs::read(env.dir.path().join(name)).unwrap();
            bytes
                .windows(place.len())
                .any(|part| part == place.as_bytes())
        };
        assert!(!holds(&a_site.stores.primary), "the sequencer has the sink");
        assert!(holds(&b_site.stores.primary), "the member's broker has it");
    }
}

/// How soon the server turns to the next request tells no more of a private space than of a missing one,
/// however many are in it (§13.9).
async fn next_answer(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let private = create_space(&mut alice).await;
    let many: Vec<Identity> = (0..200).map(|_| env.org.identity()).collect();
    for (epoch, some) in (0..).zip(many.chunks(20)) {
        add_members(&mut alice, private, epoch, &some.iter().collect::<Vec<_>>()).await;
    }
    let story = async {
        let mut took = [Vec::new(), Vec::new()];
        for _ in 0..25 {
            for (space, took) in [private, SpaceId::from_bytes(random16())]
                .into_iter()
                .zip(&mut took)
            {
                let first = bob.corr_frame(Frame::wrap(0, &read(space)).unwrap());
                let next = rtk_broker::wire::PeerDirectoryRead {};
                let next = bob.corr_frame(Frame::wrap(0, &next).unwrap());
                let began = std::time::Instant::now();
                let sent = bob.send_frames(vec![first, next]).await;
                bob.response(sent[1]).await.unwrap();
                took.push(began.elapsed());
                bob.response(sent[0]).await.unwrap();
            }
        }
        let [private, missing] = took.map(|mut all| {
            all.sort();
            all[all.len() / 2]
        });
        let allowed = missing * 2 + Duration::from_millis(1);
        assert!(
            private < allowed,
            "private {private:?}, missing {missing:?}"
        );
    };
    tokio::select! {
        () = story => {}
        () = refuse_from_afar(&mut fake, Duration::ZERO, &[], true) => {}
    }
    alice.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// A device goes on at home at once after it was removed from a space, although every partner has to be
/// asked before it hears that the space is not found, and one says nothing.
async fn removed_goes_on(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let bob_id = env.org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(a.addr, &env.ca, &bob_id).await;
    let (lost, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let own = create_space(&mut bob).await;
    resume(&mut bob, own, 0).await;
    send_text(&mut bob, lost, 1, b"still in it").await;
    let story = async {
        let removal = commit(&alice.id, lost, 1, Generation(1), &[], &[bob_id.device]);
        open_or_refusal::<SendAccepted>(&alice.call(&removal).await).unwrap();
        for _ in 0..2 {
            let frames = (0..3)
                .map(|_| {
                    let text = message(&bob_id, lost, 2, &Spec::text(), b"too late");
                    bob.corr_frame(Frame::wrap(0, &text).unwrap())
                })
                .collect();
            bob.send_frames(frames).await;
            let began = std::time::Instant::now();
            send_text(&mut bob, own, 0, b"at home").await;
            assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());
        }
    };
    tokio::select! {
        () = story => {}
        () = refuse_from_afar(&mut fake, Duration::ZERO, &[], false) => {}
    }
    alice.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// Many large answers at once: those beyond what a connection may hold are not kept, and the device
/// hears that it may ask again.
async fn answers_bounded(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let mut bob = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let seen = tokio::sync::watch::Sender::new(0);
    let blob = |space| rtk_broker::blob::BlobGet {
        space,
        blob: [7; 32],
        index: 0,
    };
    let story = async {
        for (round, blobs) in (1..).zip([false, true]) {
            let (mut whole, mut later) = (0, 0);
            let mut frames = Vec::new();
            for _ in 0..64 {
                let space = SpaceId::from_bytes(random16());
                let asks = match blobs {
                    true => Frame::wrap(0, &blob(space)),
                    false => Frame::wrap(0, &read(space)),
                };
                frames.push(bob.corr_frame(asks.unwrap()));
            }
            let asked = bob.send_frames(frames.clone()).await;
            // The device takes nothing until all are there.
            reaches(&seen, 64 * round).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            for (corr, request) in asked.into_iter().zip(frames) {
                let answer = bob.response(corr).await.unwrap();
                assert_eq!(answer.corr, corr);
                if answer.is::<Overloaded>() {
                    answer.open::<Overloaded>().unwrap();
                    later += 1;
                } else {
                    assert_eq!(answer.cap, request.cap);
                    assert_eq!(answer.op, request.op);
                    assert!(
                        answer.body == vec![corr as u8; 1_000_000],
                        "wrong payload for {corr}"
                    );
                    whole += 1;
                }
            }
            assert!(
                whole >= 4 && later > 0,
                "blobs: {blobs}, {whole} answers, {later} for later"
            );
        }
    };
    let answers = async {
        let mut asked = Vec::new();
        loop {
            match fake.recv(WAIT).await {
                Some(PeerMessage::Locate { id, .. }) => {
                    let relays = Some(0);
                    fake.send(&PeerMessage::Located { id, relays }).await;
                }
                Some(PeerMessage::Request { id, frame, .. }) => asked.push((id, frame)),
                _ => {}
            }
            // One frame of nearly the most that a frame may hold.
            if asked.len() == 64 {
                for (id, mut frame) in asked.drain(..) {
                    frame.body = vec![frame.corr as u8; 1_000_000];
                    let frames = vec![frame];
                    fake.send(&PeerMessage::Response { id, frames }).await;
                    seen.send_modify(|seen| *seen += 1);
                }
            }
        }
    };
    tokio::select! {
        () = story => {}
        () = answers => {}
    }
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// That a listed space exists is no secret. Whoever asks to join it while their org's root is in doubt hears
/// that they can't be served now, not that there is no such space.
async fn doubt_about_listed(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = rtk_broker::policy::SpacePolicy::new_private(alice.id.principal);
    policy.visibility = rtk_types::Discoverability::Listed;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    policy.card = Some(space_card(&alice.id, space, "Open", "join us"));
    let created = alice
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&created).unwrap();
    let declared = Signed::sign(
        rtk_identity::RootCompromiseStatement {
            org: f_org.id,
            root: f_org.root.verifying_key(),
            compromised_since: rtk_types::Timestamp::UNIX_EPOCH,
        },
        &f_org.root,
    );
    let statement = rtk_identity::OrgRootStatement::Compromise(declared.unwrap());
    let told = alice.call(&OrgRootSubmit { statement }).await;
    let _: AuthorityAck = open_or_refusal(&told).unwrap();
    let asks = Frame::wrap(7, &JoinCardRead { space }).unwrap();
    let route = route(fake.id, 1);
    let home = SessionId::from_bytes(random16());
    fake.send(&forwarded(1, route, space, home, &f_org.identity(), asks))
        .await;
    let answer = response(&mut fake, 1).await;
    assert_eq!(refused(&answer[0]), Outcome::TargetUnavailable);
    alice.close().await;
    drop(fake);
    a.stop().await;
}

/// A request that a device sent before it connected anew can arrive after the first one of the new
/// session. It does not take the place of that session, which goes on receiving.
async fn late_request(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let bob = f_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&bob]).await;
    let (earlier, later) = (
        SessionId::from_bytes(random16()),
        SessionId::from_bytes(random16()),
    );
    let cursors = vec![Cursor {
        space,
        after: Seq(0),
    }];
    let resume = Frame::wrap(7, &SessionResume { cursors }).unwrap();
    let reads = Frame::wrap(7, &read(space)).unwrap();
    let mut delivered = Vec::new();
    for (id, home, frame) in [
        (1, earlier, &reads),
        (2, later, &resume),
        (3, earlier, &reads),
    ] {
        let route = route(fake.id, id);
        fake.send(&forwarded(
            id.into(),
            route,
            space,
            home,
            &bob,
            frame.clone(),
        ))
        .await;
        let answer = response_keeping(&mut fake, id.into(), &mut delivered).await;
        assert_eq!(answer[0].is::<Refused>(), id == 3, "{id}: {answer:?}");
    }
    let sent = send_text(&mut alice, space, 1, b"to the new session").await;
    let deadline = tokio::time::Instant::now() + PROMPT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let message = fake.recv(left).await.expect("the message is delivered");
        if let PeerMessage::Deliver { frame, .. } = message
            && let Some(item) = Item::from_frame(&frame)
            && item.annotation().statement.seq == sent.annotation.statement.seq
        {
            break;
        }
    }
    alice.close().await;
    drop(fake);
    a.stop().await;
}

/// A device in many spaces at a partner's server goes on at home when that server stops: every answer
/// about them is late, and no request behind them is.
async fn many_spaces_away(env: Env) {
    let pair = Pair::new(&env).await;
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let mut away = Vec::new();
    for _ in 0..12 {
        away.push(space_with(&mut alice, &mut [&mut bob]).await.0);
    }
    let home = create_space(&mut bob).await;
    alice.close().await;
    pair.a.stop().await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let mut frames = Vec::new();
    for space in away {
        let cursors = vec![Cursor {
            space,
            after: Seq(0),
        }];
        frames.push(bob.corr_frame(Frame::wrap(0, &SessionResume { cursors }).unwrap()));
        frames.push(bob.corr_frame(Frame::wrap(0, &read(space)).unwrap()));
    }
    let asked = bob.send_frames(frames).await;
    let began = std::time::Instant::now();
    send_text(&mut bob, home, 0, b"at home").await;
    assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());
    for corr in asked {
        let answer = bob.response(corr).await.unwrap();
        assert_eq!(refused(&answer), Outcome::TargetUnavailable);
    }
    bob.close().await;
    pair.b.stop().await;
}

/// A peer some way off has a private space. Finding it, asking for it and asking about the made-up one takes
/// more round trips than a missing space does, and the answers leave at the same time (§13.9).
async fn partners_distance(env: Env) {
    const AWAY: Duration = Duration::from_millis(205);
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let (carol_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut carol = Client::connect(a.addr, &env.ca, &carol_id).await;
    let mut bob = Client::connect(a.addr, &env.ca, &bob_id).await;
    let here = create_space(&mut carol).await;
    let there = [SpaceId::from_bytes(random16())];
    let asks = async {
        let mut took = [Vec::new(), Vec::new(), Vec::new()];
        for _ in 0..7 {
            let missing = SpaceId::from_bytes(random16());
            for (space, took) in [here, there[0], missing].into_iter().zip(&mut took) {
                for request in [
                    Frame::wrap(0, &read(space)).unwrap(),
                    Frame::wrap(0, &JoinCardRead { space }).unwrap(),
                ] {
                    let request = bob.corr_frame(request);
                    let began = std::time::Instant::now();
                    assert_eq!(refused(&bob.call_frame(request).await), Outcome::NotFound);
                    took.push(began.elapsed());
                }
            }
        }
        took.map(|mut all| {
            all.sort();
            all[all.len() / 2]
        })
    };
    let medians = tokio::select! {
        medians = asks => medians,
        () = refuse_from_afar(&mut fake, AWAY, &there, true) => unreachable!(),
    };
    let apart = *medians.iter().max().unwrap() - *medians.iter().min().unwrap();
    assert!(apart < AWAY / 2, "here, there, missing: {medians:?}");
    carol.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// How long something may take that does not need the silent peer.
const PROMPT: Duration = Duration::from_secs(2);

/// Play a peer that has every space but `missing`, answers no request, and counts them in `seen`.
async fn answer_no_request(
    fake: &mut FakePeer,
    missing: SpaceId,
    seen: &tokio::sync::watch::Sender<usize>,
) {
    loop {
        match fake.recv(WAIT).await {
            Some(PeerMessage::Locate { id, space, .. }) => {
                let relays = (space != missing).then_some(0);
                fake.send(&PeerMessage::Located { id, relays }).await;
            }
            Some(
                PeerMessage::Request { .. }
                | PeerMessage::ValidateAdmission { .. }
                | PeerMessage::AdmittedJournalRead { .. },
            ) => {
                seen.send_modify(|seen| *seen += 1);
            }
            _ => {}
        }
    }
}

/// Hold partner permits with writes. Reads expire at the lookup deadline,
/// which is also the earliest release of a hidden refusal.
fn waiting_send(client: &mut Client, space: SpaceId) -> Frame {
    let send = message(&client.id, space, 0, &Spec::text(), b"waiting");
    client.frame(&send)
}

async fn occupy(client: &mut Client, count: usize) -> Vec<u64> {
    let frames = (0..count)
        .map(|_| waiting_send(client, SpaceId::from_bytes(random16())))
        .collect();
    client.send_frames(frames).await
}

async fn reaches(seen: &tokio::sync::watch::Sender<usize>, count: usize) {
    let mut came = seen.subscribe();
    let reached = tokio::time::timeout(WAIT, came.wait_for(|came| *came >= count)).await;
    assert!(
        reached.is_ok(),
        "{} of {count} requests came",
        *seen.borrow()
    );
}

async fn two_partners(env: &Env) -> (TestBroker, FakePeer, FakePeer) {
    let ca = PeerCa::new();
    let site = Site::main(env, &ca, "r.peers.test", env.org.id, "r.example");
    let (left, right) = (Org::new(false), Org::new(false));
    let pin = |name: &str, org: OrgId| {
        let key = FakePeer::key_below(site.id());
        let peer = Peer {
            key: key.verifying_key(),
            name: name.into(),
            address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
            roots: vec![ca.root()],
            orgs: [org].into(),
            kt: peer_kt([org]),
            handle_domains: BTreeSet::new(),
        };
        (peer, ca.issue(name), key)
    };
    let (a, cert_a, key_a) = pin("a.peers.test", left.id);
    let (b, cert_b, key_b) = pin("b.peers.test", right.id);
    let trust = [&env.org, &left, &right].map(|org| org.anchor.clone());
    let broker = site
        .start(
            env,
            vec![a, b],
            Start {
                trust: Some(trust.into()),
                ..Start::default()
            },
        )
        .await;
    let a = FakePeer::connect(&site, &ca, &cert_a, key_a, None).await;
    let b = FakePeer::connect(&site, &ca, &cert_b, key_b, None).await;
    wait_peered(&broker, a.id).await;
    wait_peered(&broker, b.id).await;
    (broker, a, b)
}

async fn longest_delay(env: Env) {
    async fn busy(peer: &mut FakePeer, homes: &[SpaceId], ms: u64) {
        let retry_after = rtk_types::DurationMs::from_millis(ms);
        loop {
            match peer.recv(WAIT).await.expect("partner link stays open") {
                PeerMessage::Locate { id, space, .. } => {
                    peer.send(&PeerMessage::Located {
                        id,
                        relays: homes.contains(&space).then_some(0),
                    })
                    .await;
                }
                PeerMessage::Request {
                    id, space, frame, ..
                } => {
                    assert!(homes.contains(&space));
                    assert!(frame.is::<SessionResume>() || frame.is::<rtk_proto::Receipts>());
                    let frames =
                        vec![Frame::wrap(frame.corr, &Overloaded { retry_after }).unwrap()];
                    peer.send(&PeerMessage::Response { id, frames }).await;
                }
                _ => {}
            }
        }
    }
    let (broker, mut a, mut b) = two_partners(&env).await;
    let device = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &device).await;
    let home = create_space(&mut owner).await;
    let sent = send_text(&mut owner, home, 0, b"read").await;
    let known = sent.annotation.statement.message_ref();
    // Receipts are grouped in space order, regardless of wire order.
    let [first, middle, last] = [1, 2, 3].map(|n| SpaceId::from_bytes([n; 16]));
    let slow = Cursor {
        space: middle,
        after: Seq(0),
    };
    let fast = Cursor {
        space: first,
        after: Seq(0),
    };
    let ask = async {
        for other in [first, last] {
            let receipts = vec![
                receipt_in(&device, other, known),
                receipt_in(&device, middle, known),
            ];
            let answer = owner.call(&rtk_proto::Receipts { receipts }).await;
            assert_eq!(retry_after(&answer).unwrap().as_millis(), 3_123);
        }
        for cursors in [vec![slow, fast], vec![fast, slow]] {
            let answer = owner.call(&SessionResume { cursors }).await;
            assert_eq!(retry_after(&answer).unwrap().as_millis(), 3_123);
        }
    };
    let slower = [middle];
    let faster = [first, last];
    tokio::select! {
        () = ask => {}
        () = busy(&mut a, &slower, 3_123) => unreachable!(),
        () = busy(&mut b, &faster, 100) => unreachable!(),
    }
    owner.close().await;
    drop((a, b));
    broker.stop().await;
}

/// Both links answer discovery but hold every forwarded send. The client
/// offers 48 different spaces to each partner, then publishes at home on
/// that same socket, without waiting for the excess sends to be refused.
async fn two_silent_partners(env: Env) {
    let (broker, mut a, mut b) = two_partners(&env).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    // Only the reader follows now. The mixed resume below must actually
    // start a subscription for the owner, even when its other cursor fails.
    let home = create_space(&mut owner).await;
    let added = add_members(&mut owner, home, 0, &[&reader.id]).await;
    resume(&mut reader, home, added).await;
    let seen_a = tokio::sync::watch::Sender::new(0);
    let seen_b = tokio::sync::watch::Sender::new(0);
    async fn hold(peer: &mut FakePeer, prefix: u8, seen: &tokio::sync::watch::Sender<usize>) {
        loop {
            match peer.recv(WAIT).await.expect("partner link stays open") {
                PeerMessage::Locate { id, space, .. } => {
                    let relays = (space.as_bytes()[0] == prefix).then_some(0);
                    peer.send(&PeerMessage::Located { id, relays }).await;
                }
                PeerMessage::Request { space, .. } => {
                    assert_eq!(space.as_bytes()[0], prefix);
                    seen.send_modify(|n| *n += 1);
                }
                _ => {}
            }
        }
    }
    let probes = |owner: &mut Client, prefix, count| {
        (0..count)
            .map(|_| {
                let mut id = random16();
                id[0] = prefix;
                waiting_send(owner, SpaceId::from_bytes(id))
            })
            .collect::<Vec<_>>()
    };
    let story = async {
        let mut first = probes(&mut owner, 1, 48);
        first.extend(probes(&mut owner, 2, 32));
        owner.send_frames(first).await;
        reaches(&seen_a, 48).await;
        reaches(&seen_b, 32).await;
        let mut batch = probes(&mut owner, 2, 16);
        let send = message(&owner.id, home, 1, &Spec::text(), b"at home");
        batch.push(owner.frame(&send));
        let mut corrs = owner.send_frames(batch).await;
        let corr = corrs.pop().unwrap();
        let accepted: SendAccepted = owner.response(corr).await.unwrap().open().unwrap();
        assert_eq!(accepted.annotation.statement.seq, Seq(added + 1));
        let delivered = items(&mut reader, 1, WAIT).await;
        assert_eq!(delivered[0].body().unwrap(), b"at home");
        assert_eq!(
            delivered[0].annotation().statement.message_ref(),
            accepted.annotation.statement.message_ref()
        );
        for corr in corrs {
            let answer = owner.response(corr).await.unwrap();
            assert_eq!(
                retry_after(&answer).unwrap().as_millis(),
                Start::default().limits.retry_after_ms
            );
        }
        assert_eq!((*seen_a.borrow(), *seen_b.borrow()), (48, 32));

        // A successful subscription cannot hide another that never got
        // a partner permit. Check both orders and retry the home cursor.
        let mut remote = random16();
        remote[0] = 2;
        let local = Cursor {
            space: home,
            after: Seq(added + 1),
        };
        let away = Cursor {
            space: SpaceId::from_bytes(remote),
            after: Seq(0),
        };
        for cursors in [vec![local, away], vec![away, local]] {
            let answer = owner.call(&SessionResume { cursors }).await;
            assert_eq!(
                retry_after(&answer).expect("incomplete resume").as_millis(),
                Start::default().limits.retry_after_ms
            );
        }
        let next = send_text(&mut reader, home, 1, b"still subscribed").await;
        let got = items_through(&mut owner, added + 2, WAIT).await;
        assert_seqs(&got, &broker.key, &[added + 2]);
        assert_eq!(
            got.last().unwrap().annotation().statement.message_ref(),
            next.annotation.statement.message_ref()
        );
        resume(&mut owner, home, added + 2).await;
        assert_eq!((*seen_a.borrow(), *seen_b.borrow()), (48, 32));
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(20), story) => result.expect("home progress before the 30-second peer timeout"),
        () = hold(&mut a, 1, &seen_a) => unreachable!(),
        () = hold(&mut b, 2, &seen_b) => unreachable!(),
    }
    owner.close().await;
    reader.close().await;
    drop((a, b));
    broker.stop().await;
}

/// While a partner's server leaves requests unanswered, a device goes on sending and receiving in its
/// spaces at home, also with more such requests than a connection holds. Those beyond are refused.
async fn silent_peer(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(a.addr, &env.ca, &bob_id).await;
    let (home, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let private = create_space(&mut alice).await;
    let missing = SpaceId::from_bytes(random16());
    let seen = tokio::sync::watch::Sender::new(0);
    let story = async {
        let mut asked = Vec::new();
        for open in [1, 3, 60, 10] {
            if asked.len() == 64 {
                reaches(&seen, 64).await;
            }
            asked.extend(occupy(&mut bob, open).await);
            let began = std::time::Instant::now();
            send_text(&mut bob, home, 1, b"to a space at home").await;
            assert!(
                began.elapsed() < PROMPT,
                "{open} open: {:?}",
                began.elapsed()
            );
            let began = std::time::Instant::now();
            let sent = send_text(&mut alice, home, 1, b"from a colleague").await;
            items_through(&mut bob, sent.annotation.statement.seq.0, WAIT).await;
            assert!(
                began.elapsed() < PROMPT,
                "{open} open: {:?}",
                began.elapsed()
            );
        }
        // A busy route must not distinguish a space at the partner
        // from a private local one or a missing identifier (§13.9).
        let mut excess = asked.split_off(64);
        let probes = [private, missing].map(|space| bob.frame(&read(space)));
        excess.extend(bob.send_frames(probes.into()).await);
        for corr in excess {
            let reply = bob.response(corr).await.unwrap();
            assert_eq!(
                retry_after(&reply).unwrap().as_millis(),
                Start::default().limits.retry_after_ms
            );
        }
        assert_eq!(*seen.borrow(), 64);
    };
    tokio::select! {
        () = story => {}
        () = answer_no_request(&mut fake, missing, &seen) => {}
    }
    alice.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
}

/// Whether a commit may add somebody of a partner's org, that partner's server says. While it does not,
/// the committer's other spaces go on.
async fn silent_home(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let (alice_id, eve_id) = (env.org.identity(), f_org.identity());
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let shared = create_space(&mut alice).await;
    let other = create_space(&mut alice).await;
    let seen = tokio::sync::watch::Sender::new(0);
    let story = async {
        let mut adding = commit(&alice_id, shared, 0, Generation(1), &[&eve_id], &[]);
        permit(&mut adding, &[&eve_id], shared, site.id());
        let adding = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
        alice.send_frames(vec![adding]).await;
        reaches(&seen, 1).await;
        let began = std::time::Instant::now();
        send_text(&mut alice, other, 0, b"elsewhere").await;
        assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());
    };
    tokio::select! {
        () = story => {}
        () = answer_no_request(&mut fake, other, &seen) => {}
    }
    alice.close().await;
    drop(fake);
    a.stop().await;
}

/// Whether the peer delivers the message `sent` to it, among what comes promptly.
async fn delivers(fake: &mut FakePeer, sent: &SendAccepted) -> bool {
    let deadline = tokio::time::Instant::now() + PROMPT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match fake.recv(left).await {
            Some(PeerMessage::Deliver { frame, .. })
                if Item::from_frame(&frame).is_some_and(|item| {
                    item.annotation().statement.seq == sent.annotation.statement.seq
                }) =>
            {
                return true;
            }
            Some(_) => {}
            None => return false,
        }
    }
}

/// A device connects anew and its earlier session ends. Whatever still arrives of that one, in whatever
/// order, the later session goes on being served.
async fn late_after_the_end(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let bob = f_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&bob]).await;
    let [silent, earlier, later] = [(); 3].map(|()| SessionId::from_bytes(random16()));
    let cursors = vec![Cursor {
        space,
        after: Seq(0),
    }];
    let resume = Frame::wrap(7, &SessionResume { cursors }).unwrap();
    let reads = Frame::wrap(7, &read(space)).unwrap();
    // The end of a session, or a request of one and whether it is served.
    let steps = [
        (silent, None),
        (silent, Some((&reads, false))),
        (earlier, Some((&reads, true))),
        (earlier, None),
        (later, Some((&resume, true))),
        (earlier, Some((&reads, false))),
        (silent, Some((&reads, false))),
        (earlier, None),
        (later, Some((&reads, true))),
    ];
    for (id, (home, step)) in (1..).zip(steps) {
        let Some((frame, served)) = step else {
            let device = (bob.principal, bob.device);
            let session = home;
            fake.send(&PeerMessage::Ended { device, session }).await;
            continue;
        };
        let route = route(fake.id, id);
        let request = forwarded(id.into(), route, space, home, &bob, frame.clone());
        fake.send(&request).await;
        let answer = response(&mut fake, id.into()).await;
        let refusal = answer[0].is::<Refused>().then(|| refused(&answer[0]));
        let expected = (!served).then_some(Outcome::TargetUnavailable);
        assert_eq!(refusal, expected, "step {id}");
    }
    let sent = send_text(&mut alice, space, 1, b"to the new session").await;
    assert!(delivers(&mut fake, &sent).await, "the message is delivered");
    alice.close().await;
    drop(fake);
    a.stop().await;
}

async fn two_neighbors(
    env: &Env,
    same_org: bool,
) -> (TestBroker, Org, FakePeer, FakePeer, Site, PeerCa) {
    let ca = PeerCa::new();
    let site = Site::main(env, &ca, "r.peers.test", env.org.id, "r.example");
    let (h_org, q_org) = (Org::new(false), Org::new(false));
    let (h_key, q_key) = (
        FakePeer::key_below(site.id()),
        FakePeer::key_below(site.id()),
    );
    let (h_cert, q_cert) = (ca.issue("h.peers.test"), ca.issue("q.peers.test"));
    let pin = |key: &SigningKey, name: &str, org: OrgId| Peer {
        key: key.verifying_key(),
        name: name.into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [org].into(),
        kt: peer_kt([org]),
        handle_domains: ["both.example".to_owned()].into(),
    };
    let peers = vec![
        pin(&h_key, "h.peers.test", h_org.id),
        pin(
            &q_key,
            "q.peers.test",
            if same_org { h_org.id } else { q_org.id },
        ),
    ];
    let trust = [&env.org, &h_org, &q_org].map(|org| org.anchor.clone());
    let options = Start {
        trust: Some(trust.into()),
        ..Start::default()
    };
    let r = site.start(env, peers, options).await;
    let h = FakePeer::connect(&site, &ca, &h_cert, h_key, None).await;
    let q = FakePeer::connect(&site, &ca, &q_cert, q_key, None).await;
    wait_peered(&r, h.id).await;
    wait_peered(&r, q.id).await;
    (r, h_org, h, q, site, ca)
}

/// The old link has a relay to Q. Its end must reach Q, without cancelling
/// the subscription that the replacement link established at R.
async fn overlap(env: Env) {
    let (r, org, mut old, mut q, site, ca) = two_neighbors(&env, false).await;
    let previous = org.identity();
    let away = SpaceId::from_bytes(random16());
    let home = SessionId::from_bytes(random16());
    old.send(&forwarded(
        1,
        route(old.id, 1),
        away,
        home,
        &previous,
        Frame::wrap(7, &read(away)).unwrap(),
    ))
    .await;
    loop {
        match q.recv(WAIT).await.unwrap() {
            PeerMessage::Locate { id, .. } => {
                q.send(&PeerMessage::Located {
                    id,
                    relays: Some(0),
                })
                .await
            }
            PeerMessage::Request { session, .. } => {
                assert_eq!(session, home);
                break;
            }
            _ => {}
        }
    }
    let bob = org.identity();
    let mut alice = Client::connect(r.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    let after = Seq(add_members(&mut alice, space, 0, &[&bob]).await);
    let mut new =
        FakePeer::connect(&site, &ca, &ca.issue("h.peers.test"), old.key.clone(), None).await;
    wait_peered(&r, new.id).await;
    let session = SessionId::from_bytes(random16());
    let resume = SessionResume {
        cursors: vec![Cursor { space, after }],
    };
    new.send(&forwarded(
        2,
        route(new.id, 2),
        space,
        session,
        &bob,
        Frame::wrap(8, &resume).unwrap(),
    ))
    .await;
    let answer = response(&mut new, 2).await;
    assert!(!answer[0].is::<Refused>(), "{answer:?}");
    drop(old);
    loop {
        if let PeerMessage::Ended { device, session } = q.recv(WAIT).await.expect("old relay ended")
        {
            assert_eq!(
                (device, session),
                ((previous.principal, previous.device), home)
            );
            break;
        }
    }
    let sent = send_text(&mut alice, space, 1, b"after replacement").await;
    assert!(
        delivers(&mut new, &sent).await,
        "replacement subscription survived"
    );
    alice.close().await;
    drop((new, q));
    r.stop().await;
}

/// Both peers are pinned for the organization. Only the second validated the addition.
async fn admitted_at_second(
    env: &Env,
) -> (
    TestBroker,
    Org,
    FakePeer,
    FakePeer,
    Client,
    Identity,
    SpaceId,
) {
    let (r, org, mut h, mut q, ..) = two_neighbors(env, true).await;
    if h.id > q.id {
        std::mem::swap(&mut h, &mut q);
    }
    let alice_id = env.org.identity();
    let mut alice = Client::connect(r.addr, &env.ca, &alice_id).await;
    let bob = org.identity();
    let space = create_space(&mut alice).await;
    let mut adding = commit(&alice_id, space, 0, Generation(1), &[&bob], &[]);
    permit(&mut adding, &[&bob], space, r.id);
    let frame = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
    let sent = alice.send_frames(vec![frame]).await;
    let (absent, found) = tokio::join!(
        asked_about_an_addition(&mut h),
        asked_about_an_addition(&mut q)
    );
    let PeerMessage::ValidateAdmission { id, .. } = absent else {
        unreachable!()
    };
    h.send(&PeerMessage::AdmissionValidated {
        id,
        validation: None,
    })
    .await;
    let proof = vouched(&q.key, found);
    q.send(&proof).await;
    open_or_refusal::<SendAccepted>(&alice.response(sent[0]).await.unwrap()).unwrap();

    (r, org, h, q, alice, bob, space)
}

async fn journal_share(env: Env) {
    for full_home in [false, true] {
        let (r, org, mut first, mut home, mut reader, member, space) =
            admitted_at_second(&env).await;
        let seen = tokio::sync::watch::Sender::new(0);
        let page = IdentityLog {
            entries: Vec::new(),
            through: 0,
            progress: None,
        };
        let story = async {
            occupy(&mut reader, 64).await;
            reaches(&seen, 64).await;
            let reply = reader.call(&through(&member, space, Some(org.id))).await;
            if full_home {
                assert!(reply.is::<Overloaded>());
            } else {
                assert_eq!(open_or_refusal::<IdentityLog>(&reply), Ok(page.clone()));
            }
        };
        let serve = async |peer: &mut FakePeer, validated: bool| {
            loop {
                match peer.recv(WAIT).await.expect("partner link stays open") {
                    PeerMessage::Locate { id, .. } => {
                        let relays = (validated == full_home).then_some(0);
                        peer.send(&PeerMessage::Located { id, relays }).await;
                    }
                    PeerMessage::Request { .. } => {
                        assert_eq!(validated, full_home);
                        seen.send_modify(|count| *count += 1);
                    }
                    PeerMessage::AdmittedJournalRead { id, .. } => {
                        assert!(validated && !full_home);
                        peer.send(&PeerMessage::Journal {
                            id,
                            page: Some(Box::new(page.clone())),
                            refused: None,
                        })
                        .await;
                    }
                    _ => {}
                }
            }
        };
        tokio::select! {
            () = story => {}
            () = serve(&mut first, false) => unreachable!(),
            () = serve(&mut home, true) => unreachable!(),
        }
        reader.close().await;
        drop((first, home));
        r.stop().await;
    }
}

async fn two_homes(env: Env) {
    use rtk_broker::wire::{
        AcrossRequest, IntroductionAcross, IntroductionCards, IntroductionStep, IntroductionSubmit,
    };
    let (r, org, mut h, mut q, mut alice, bob, _) = admitted_at_second(&env).await;
    let introduction = IntroductionAcross {
        org: org.id,
        request: AcrossRequest::Submit(IntroductionSubmit {
            recipient: bob.principal,
            id: rtk_types::IntroductionId::from_bytes(random16()),
            step: IntroductionStep::Introduce(b"invitation".to_vec().into()),
        }),
    };
    let frame = alice.corr_frame(Frame::wrap(0, &introduction).unwrap());
    let sent = alice.send_frames(vec![frame]).await;
    let mut questions = [0, 0];
    let mut changes = [0, 0];
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let (index, message) = tokio::select! {
            msg = h.recv(WAIT) => (0, msg),
            msg = q.recv(WAIT) => (1, msg),
            () = tokio::time::sleep_until(deadline) => panic!("waiting for introduction"),
        };
        let peer = if index == 0 { &mut h } else { &mut q };
        match message.expect("linked") {
            PeerMessage::Locate { id, .. } => {
                peer.send(&PeerMessage::Located { id, relays: None }).await
            }
            PeerMessage::Request { id, frame, .. } => {
                let reply = match frame.open::<IntroductionAcross>().unwrap().request {
                    AcrossRequest::Cards(read) => {
                        assert_eq!(read.principal, bob.principal);
                        questions[index] += 1;
                        if index == 0 {
                            Frame::wrap(
                                frame.corr,
                                &Refused {
                                    outcome: Outcome::NotFound,
                                },
                            )
                            .unwrap()
                        } else {
                            Frame::wrap(
                                frame.corr,
                                &IntroductionCards {
                                    cards: vec![(bob.device, b"card".to_vec().into())],
                                },
                            )
                            .unwrap()
                        }
                    }
                    AcrossRequest::Submit(change) => {
                        assert_eq!(AcrossRequest::Submit(change), introduction.request);
                        changes[index] += 1;
                        Frame::wrap(
                            frame.corr,
                            &Accepted {
                                seq: None,
                                data: None,
                            },
                        )
                        .unwrap()
                    }
                    AcrossRequest::Read(_) => panic!("unexpected read"),
                };
                peer.send(&PeerMessage::Response {
                    id,
                    frames: vec![reply],
                })
                .await;
                if changes[1] == 1 {
                    break;
                }
            }
            _ => {}
        }
    }
    open_or_refusal::<Accepted>(&alice.response(sent[0]).await.unwrap()).unwrap();
    assert_eq!(questions, [1, 1]);
    assert_eq!(changes, [0, 1]);
    for peer in [&mut h, &mut q] {
        while let Some(message) = peer.recv(QUIET).await {
            assert!(!matches!(message, PeerMessage::Request { .. }));
        }
    }
    alice.close().await;
    drop((h, q));
    r.stop().await;
}

/// Both peers claim the same domain. Neither one was uniquely selected to answer.
async fn ambiguous_handle(env: Env) {
    let (r, _, h, q, ..) = two_neighbors(&env, false).await;
    let https = Https::new(r.addr, &env.ca);
    let reply = https
        .request(
            "POST",
            "/v1/kt/lookup",
            rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Handle(
                "name@both.example".into(),
            ))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(reply.status, 503);
    drop((h, q));
    r.stop().await;
}

/// The last hop of these two-broker routes supplies its own signed statement.
async fn send_routed(peer: &mut FakePeer, mut message: PeerMessage) {
    if let PeerMessage::Request { route, origin, .. } = &mut message
        && route.path.len() == 2
    {
        assert_eq!(route.path[1], peer.id);
        origin.forwarders.push(rtk_broker::wire::Forwarder {
            key: peer.key.verifying_key(),
            statement: rtk_kt::sign_operator_statement(
                rtk_broker::operator_statement(&operator()),
                &peer.key,
            )
            .unwrap(),
        });
    }
    peer.send(&message).await;
}

/// The same authenticated home session arrives directly and via a forwarding peer.
async fn two_routes(env: Env) {
    let (r, org, mut h, mut q, ..) = two_neighbors(&env, true).await;
    let bob = org.identity();
    let mut alice = Client::connect(r.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    let through = Seq(add_members(&mut alice, space, 0, &[&bob]).await);
    let session = SessionId::from_bytes(random16());
    let device = (bob.principal, bob.device);
    let home = h.id;
    for id in 1..=4 {
        let mut path = route(home, id);
        let peer = if id == 2 || id == 4 {
            path.path.push(q.id);
            path.hops_left -= 1;
            &mut q
        } else {
            &mut h
        };
        let frame = Frame::wrap(
            7,
            &CursorRead {
                after: through,
                ..read(space)
            },
        )
        .unwrap();
        send_routed(
            peer,
            forwarded(id.into(), path, space, session, &bob, frame),
        )
        .await;
        let frames = response(peer, id.into()).await;
        let end = frames[0].open::<rtk_proto::CursorEnd>().unwrap();
        assert_eq!((end.space, end.through), (space, through));
        if id == 3 {
            h.send(&PeerMessage::Ended { device, session }).await;
        }
    }
    // A previous disclosure does not authorize a later omission.
    let mut path = route(home, 5);
    path.path.push(q.id);
    path.hops_left -= 1;
    let frame = Frame::wrap(7, &read(space)).unwrap();
    q.send(&forwarded(5, path, space, session, &bob, frame))
        .await;
    assert_eq!(
        refused(&response(&mut q, 5).await[0]),
        Outcome::TargetUnavailable
    );
    q.send(&PeerMessage::Ended { device, session }).await;
    alice.close().await;
    drop((h, q));
    r.stop().await;
}

/// The home server lost its direct link, which this broker has not noticed. The device connected to
/// it anew, and its requests come through the forwarding peer from now on.
async fn another_route(env: Env) {
    let (r, org, mut h, mut q, ..) = two_neighbors(&env, true).await;
    let bob = org.identity();
    let mut alice = Client::connect(r.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    let through = Seq(add_members(&mut alice, space, 0, &[&bob]).await);
    let home = h.id;
    for id in 1..=2 {
        let mut path = route(home, id);
        let peer = if id == 2 {
            path.path.push(q.id);
            path.hops_left -= 1;
            &mut q
        } else {
            &mut h
        };
        let read = CursorRead {
            after: through,
            ..read(space)
        };
        let frame = Frame::wrap(7, &read).unwrap();
        let session = SessionId::from_bytes(random16());
        send_routed(
            peer,
            forwarded(id.into(), path, space, session, &bob, frame),
        )
        .await;
        let frames = response(peer, id.into()).await;
        let end = frames[0]
            .open::<rtk_proto::CursorEnd>()
            .unwrap_or_else(|_| panic!("request {id}: {:?}", refused(&frames[0])));
        assert_eq!((end.space, end.through), (space, through));
    }
    alice.close().await;
    drop((h, q));
    r.stop().await;
}

/// The later session is served through H. Then a request of `other` session arrives through Q. The later
/// one is either still served or its home hears that it ended.
async fn reader_after_a_request_of(env: Env, other_session: bool) {
    let (r, org, mut h, mut q, ..) = two_neighbors(&env, true).await;
    let bob = org.identity();
    let mut alice = Client::connect(r.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    let through = Seq(add_members(&mut alice, space, 0, &[&bob]).await);
    let home = h.id;
    let later = SessionId::from_bytes(random16());
    let earlier = SessionId::from_bytes(random16());
    let ask = || {
        let read = CursorRead {
            after: through,
            ..read(space)
        };
        Frame::wrap(7, &read).unwrap()
    };
    h.send(&forwarded(1, route(home, 1), space, later, &bob, ask()))
        .await;
    response(&mut h, 1).await[0]
        .open::<rtk_proto::CursorEnd>()
        .unwrap();
    let mut path = route(home, 2);
    path.path.push(q.id);
    path.hops_left -= 1;
    let through_q = if other_session { earlier } else { later };
    send_routed(&mut q, forwarded(2, path, space, through_q, &bob, ask())).await;
    response(&mut q, 2).await[0]
        .open::<rtk_proto::CursorEnd>()
        .unwrap();
    // A message for the device, which H's session must get, or H must hear why not.
    let sent = send_text(&mut alice, space, 1, b"for the later session").await;
    let _ = sent;
    let mut heard = false;
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    while let Some(message) = h
        .recv(until.saturating_duration_since(tokio::time::Instant::now()))
        .await
    {
        heard |= matches!(&message, PeerMessage::Ended { session, .. } if *session == later);
    }
    h.send(&forwarded(3, route(home, 3), space, later, &bob, ask()))
        .await;
    let frames = response(&mut h, 3).await;
    let served = frames[0].open::<Refused>().is_err();
    assert!(
        heard || served,
        "the later session is refused ({:?}) and its home was not told",
        refused(&frames[0])
    );
    alice.close().await;
    drop((h, q));
    r.stop().await;
}

async fn reader_silent_end(env: Env) {
    reader_after_a_request_of(env, true).await;
}

async fn reader_silent_end_control(env: Env) {
    reader_after_a_request_of(env, false).await;
}

async fn reader_renewed_credential(env: Env, another: bool) {
    let (r, org, mut h, mut q, ..) = two_neighbors(&env, true).await;
    let mut bob = org.identity();
    let mut alice = Client::connect(r.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    let through = Seq(add_members(&mut alice, space, 0, &[&bob]).await);
    let home = h.id;
    for id in 1..=2u8 {
        let mut path = route(home, id);
        let peer = if id == 2 && another {
            path.path.push(q.id);
            path.hops_left -= 1;
            &mut q
        } else {
            &mut h
        };
        if id == 2 {
            let mut renewed = bob.credential.statement.clone();
            renewed.issued_at = rtk_types::Timestamp::from_millis(1_000);
            bob.credential = org.sign_credential(renewed);
        }
        let read = CursorRead {
            after: through,
            ..read(space)
        };
        let frame = Frame::wrap(7, &read).unwrap();
        let session = SessionId::from_bytes(random16());
        send_routed(
            peer,
            forwarded(id.into(), path, space, session, &bob, frame),
        )
        .await;
        let frames = response(peer, id.into()).await;
        if frames[0].open::<Refused>().is_ok() {
            assert_eq!(refused(&frames[0]), Outcome::TargetUnavailable);
            assert!(id == 2 && another);
        }
    }
    alice.close().await;
    drop((h, q));
    r.stop().await;
}

async fn reader_renewed(env: Env) {
    reader_renewed_credential(env, true).await;
}

async fn reader_renewed_control(env: Env) {
    reader_renewed_credential(env, false).await;
}

/// One request has reached Q and a second is looking for another space when H disconnects.
/// Complete the lookup as soon as Q hears the end of the first relay.
async fn late_lookup(env: Env) {
    let (r, org, mut h, mut q, ..) = two_neighbors(&env, false).await;
    let bob = org.identity();
    let session = SessionId::from_bytes(random16());
    let device = (bob.principal, bob.device);
    for id in 1..=2 {
        let space = SpaceId::from_bytes(random16());
        let frame = Frame::wrap(7, &read(space)).unwrap();
        h.send(&forwarded(
            id.into(),
            route(h.id, id),
            space,
            session,
            &bob,
            frame,
        ))
        .await;
        let lookup = loop {
            if let PeerMessage::Locate { id, .. } = q.recv(WAIT).await.unwrap() {
                break id;
            }
        };
        if id == 2 {
            let point = format!("broker.relay_ended.{}", device.1);
            rtk_env::failpoints::set(&point, rtk_env::failpoints::Action::Error);
            h.send(&PeerMessage::Ended { device, session }).await;
            loop {
                if let PeerMessage::Ended { session: ended, .. } = q.recv(WAIT).await.unwrap() {
                    assert_eq!(session, ended);
                    break;
                }
            }
            rtk_env::failpoints::remove(&point);
        }
        q.send(&PeerMessage::Located {
            id: lookup,
            relays: Some(0),
        })
        .await;
        if id == 1 {
            loop {
                if let PeerMessage::Request { .. } = q.recv(WAIT).await.unwrap() {
                    break;
                }
            }
        }
    }
    let deadline = tokio::time::Instant::now() + PROMPT;
    while let Some(msg) = q
        .recv(deadline.saturating_duration_since(tokio::time::Instant::now()))
        .await
    {
        assert!(
            !matches!(msg, PeerMessage::Request { .. }),
            "request after Ended"
        );
    }
    drop((h, q));
    r.stop().await;
}

/// A broker in the middle looks for the space before it passes a request on. When the session of that
/// request ends meanwhile, or a later one follows it, the sequencer hears of the later one alone.
async fn ended_in_the_middle(env: Env) {
    let (r, h_org, mut h, mut q, ..) = two_neighbors(&env, false).await;
    let mut id = 0;
    for ends in [true, false] {
        let bob = h_org.identity();
        let [earlier, later] = [(); 2].map(|()| SessionId::from_bytes(random16()));
        let [sought, known] = [(); 2].map(|()| SpaceId::from_bytes(random16()));
        let first = id + 1;
        let request = |id: u8, space, home| {
            let frame = Frame::wrap(7, &read(space)).unwrap();
            forwarded(id.into(), route(h.id, id), space, home, &bob, frame)
        };
        let (late, next) = (
            request(first, sought, earlier),
            request(first + 1, known, later),
        );
        id += 2;
        h.send(&late).await;
        let question = loop {
            if let Some(PeerMessage::Locate { id, space, .. }) = q.recv(WAIT).await {
                assert_eq!(space, sought);
                break id;
            }
        };
        let (device, session) = ((bob.principal, bob.device), earlier);
        if ends {
            h.send(&PeerMessage::Ended { device, session }).await;
        }
        h.send(&next).await;
        // The answer about the first space comes when the later session is already served.
        let mut homes = Vec::new();
        let deadline = tokio::time::Instant::now() + PROMPT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match q.recv(left).await {
                Some(PeerMessage::Locate { id, space, .. }) => {
                    assert_eq!(space, known);
                    let relays = Some(0);
                    q.send(&PeerMessage::Located { id, relays }).await;
                }
                Some(PeerMessage::Request {
                    id, session, frame, ..
                }) => {
                    homes.push(session);
                    let outcome = Outcome::NotFound;
                    let frames = vec![Frame::wrap(frame.corr, &Refused { outcome }).unwrap()];
                    q.send(&PeerMessage::Response { id, frames }).await;
                    if homes.len() == 1 {
                        let (id, relays) = (question, Some(0));
                        q.send(&PeerMessage::Located { id, relays }).await;
                    }
                }
                Some(_) => {}
                None => break,
            }
        }
        assert_eq!(homes, [later], "ends: {ends}");
        // The later session still ends for the device when it ends at the sequencer.
        let session = later;
        q.send(&PeerMessage::Ended { device, session }).await;
        loop {
            if let PeerMessage::Ended { device, session } = h.recv(WAIT).await.expect("the end") {
                assert_eq!((device, session), ((bob.principal, bob.device), later));
                break;
            }
        }
    }
    drop((h, q));
    r.stop().await;
}

/// A partner that is slow to vouch for devices is asked about few at a time, so somebody else's request
/// reaches it. Each commit must be locally admissible to reach the partner.
async fn room_beside_additions(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let alice_id = env.org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut dave = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let added: Vec<Identity> = (0..16).map(|_| f_org.identity()).collect();
    let added: Vec<&Identity> = added.iter().collect();
    let mut commits = Vec::new();
    for _ in 0..14 {
        let space = create_space(&mut alice).await;
        let mut adding = commit(&alice_id, space, 0, Generation(1), &added, &[]);
        permit(&mut adding, &added, space, site.id());
        commits.push(alice.corr_frame(Frame::wrap(0, &adding).unwrap()));
    }
    let seen = tokio::sync::watch::Sender::new(0);
    let story = async {
        alice.send_frames(commits).await;
        reaches(&seen, 1).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let began = std::time::Instant::now();
        let elsewhere = read(SpaceId::from_bytes(random16()));
        assert_eq!(refused(&dave.call(&elsewhere).await), Outcome::NotFound);
        assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());
    };
    let answers = async {
        loop {
            match fake.recv(WAIT).await {
                Some(PeerMessage::Locate { id, .. }) => {
                    let relays = Some(0);
                    fake.send(&PeerMessage::Located { id, relays }).await;
                }
                Some(PeerMessage::Request { id, frame, .. }) => {
                    let outcome = Outcome::NotFound;
                    let frames = vec![Frame::wrap(frame.corr, &Refused { outcome }).unwrap()];
                    fake.send(&PeerMessage::Response { id, frames }).await;
                }
                Some(PeerMessage::ValidateAdmission { .. }) => seen.send_modify(|seen| *seen += 1),
                _ => {}
            }
        }
    };
    tokio::select! {
        () = story => {}
        () = answers => {}
    }
    alice.close().await;
    dave.close().await;
    drop(fake);
    a.stop().await;
}

/// The commit of `alice` that adds `eve` to a new space, with a permission that lasts for `lasts`.
async fn brief_addition(
    alice: &mut Client,
    eve: &Identity,
    sequencer: BrokerId,
    lasts: rtk_types::DurationMs,
) -> rtk_broker::wire::MembershipCommit {
    let space = create_space(alice).await;
    let mut adding = commit(&alice.id, space, 0, Generation(1), &[eve], &[]);
    permit(&mut adding, &[eve], space, sequencer);
    let mut permission = adding.permissions.remove(0).statement;
    permission.expires = now().saturating_add(lasts);
    adding
        .permissions
        .push(Signed::sign(permission, &eve.key).unwrap());
    adding
}

/// Nobody has decided about a device while its home says nothing or can't be reached, so the committer
/// is to ask again. That ends when the permission does.
async fn addition_without_an_answer(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let eve = f_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let hour = rtk_types::DurationMs::from_hours(1);
    let adding = brief_addition(&mut alice, &eve, site.id(), hour).await;
    let brief = rtk_types::DurationMs::from_secs(40);
    let running_out = brief_addition(&mut alice, &eve, site.id(), brief).await;
    let runs_out = tokio::time::Instant::now() + Duration::from_secs(40);

    // Asked, and silent.
    let frame = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
    let sent = alice.send_frames(vec![frame]).await;
    asked_about_an_addition(&mut fake).await;
    let wait = Duration::from_secs(35);
    let answer = alice.response_within(sent[0], wait).await.unwrap();
    assert_eq!(refused(&answer), Outcome::TargetUnavailable);
    // Asked, and gone before it answered.
    let frame = alice.corr_frame(Frame::wrap(0, &adding).unwrap());
    let sent = alice.send_frames(vec![frame]).await;
    asked_about_an_addition(&mut fake).await;
    drop(fake);
    let answer = alice.response(sent[0]).await.unwrap();
    assert_eq!(refused(&answer), Outcome::TargetUnavailable);
    // Not to be reached.
    for adding in [&adding, &running_out] {
        let answer = alice.call(adding).await;
        assert_eq!(refused(&answer), Outcome::TargetUnavailable);
    }
    tokio::time::sleep_until(runs_out + Duration::from_millis(200)).await;
    let answer = alice.call(&running_out).await;
    assert_eq!(refused(&answer), Outcome::NotFound);
    alice.close().await;
    a.stop().await;
}

/// A colleague at a partner is added although the partner's server restarts meanwhile: the same commit is
/// taken when it is back. A device that the partner does not know is refused for good.
async fn addition_when_back(env: Env) {
    let pair = Pair::new(&env).await;
    let (alice_id, bob_id) = (env.org.identity(), pair.b_org.identity());
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let entry = kt_entry_of(bob_id.principal, &bob_id.credential, &[&bob_id.certificate]);
    let publication = pair.b_org.sign_kt(KtPublication {
        org: pair.b_org.id,
        entry,
        previous: None,
        journal: 0,
        issued_at: now(),
    });
    let published = bob.call(&KtPublish { publication }).await;
    open_or_refusal::<KtPublished>(&published).unwrap();
    let space = create_space(&mut alice).await;
    let unknown = pair.b_org.identity();
    let of_nobody = permitted_commit(&alice_id, &unknown, space, 0, pair.a_site.id());
    let answer = alice.call(&of_nobody).await;
    assert_eq!(refused(&answer), Outcome::NotFound);

    let adding = permitted_commit(&alice_id, &bob_id, space, 0, pair.a_site.id());
    pair.b.stop().await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while pair.a.running.peered(pair.b_site.id()) {
        assert!(tokio::time::Instant::now() < deadline, "the link went down");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let answer = alice.call(&adding).await;
    assert_eq!(refused(&answer), Outcome::TargetUnavailable);
    let peers = vec![pair.a_site.as_peer(&pair.ca)];
    let options = Pair::options(&env, &pair.b_org);
    let b = pair.b_site.start(&env, peers, options).await;
    wait_peered(&pair.a, pair.b_site.id()).await;
    wait_peered(&b, pair.a_site.id()).await;
    open_or_refusal::<SendAccepted>(&alice.call(&adding).await).unwrap();
    alice.close().await;
    pair.a.stop().await;
    b.stop().await;
}

/// A broker that can't say whether it knows a device, here because it stopped after a restore, says
/// nothing. An empty answer would tell the asker that it does not know it.
async fn trouble_is_no_denial(env: Env) {
    let f_org = Org::new(false);
    let options = Start {
        witnessed: Some(missing_revocation(env.org.identity().principal)),
        ..Start::default()
    };
    let (_, a, mut fake) = with_fake_peer_options(&env, &f_org, None, options).await;
    assert_eq!(a.mode, rtk_broker::ServingMode::FailClosed);
    let bob = env.org.identity();
    let space = SpaceId::from_bytes(random16());
    let commit = permitted_commit(&f_org.identity(), &bob, space, 0, fake.id);
    fake.send(&PeerMessage::ValidateAdmission {
        id: 1,
        certificate: Box::new(bob.certificate.clone()),
        permission: Box::new(commit.permissions[0].clone()),
    })
    .await;
    let deadline = tokio::time::Instant::now() + PROMPT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match fake.recv(left).await {
            Some(PeerMessage::AdmissionValidated { validation, .. }) => {
                panic!("answered with {validation:?}")
            }
            Some(_) => {}
            None => break,
        }
    }
    drop(fake);
    a.stop().await;
}

/// A member's device asks for proof of its membership. What that rests on may end while its home is
/// asked, so it is judged with what holds afterwards.
async fn upgrade_after_the_answer(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let key = fake.key.clone();
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    for (id, meanwhile) in (1..).zip(["nothing", "removed", "ran out"]) {
        let bob = f_org.identity();
        let space = create_space(&mut alice).await;
        add_members(&mut alice, space, 0, &[&bob]).await;
        let lasts = match meanwhile {
            "ran out" => rtk_types::DurationMs::from_millis(700),
            _ => rtk_types::DurationMs::from_hours(1),
        };
        let permission = rtk_broker::identity_admission::JournalPermission {
            home: None,
            principal: bob.principal,
            org: f_org.id,
            device: bob.device,
            space,
            sequencer: site.id(),
            expires: now().saturating_add(lasts),
            consent: None,
        };
        let permission = Signed::sign(permission, &bob.key).unwrap();
        let upgrade = rtk_broker::wire::IdentityMembership { permission };
        let home = SessionId::from_bytes(random16());
        let frame = Frame::wrap(7, &upgrade).unwrap();
        let request = forwarded(id.into(), route(fake.id, id), space, home, &bob, frame);
        fake.send(&request).await;
        let question = asked_about_an_addition(&mut fake).await;
        match meanwhile {
            "removed" => {
                let gone = commit(&alice.id, space, 1, Generation(1), &[], &[bob.device]);
                open_or_refusal::<SendAccepted>(&alice.call(&gone).await).unwrap();
            }
            "ran out" => tokio::time::sleep(Duration::from_millis(900)).await,
            _ => {}
        }
        fake.send(&vouched(&key, question)).await;
        let answer = response(&mut fake, id.into()).await;
        let answer =
            open_or_refusal::<rtk_broker::wire::IdentityMembershipAccepted>(&answer[0]).map(|_| ());
        let expected = match meanwhile {
            "nothing" => Ok(()),
            _ => Err(Outcome::NotFound),
        };
        assert_eq!(answer, expected, "{meanwhile}");
    }
    alice.close().await;
    drop(fake);
    a.stop().await;
}

/// While the store fails, nobody can say who is in the space. A partner's device hears that, and not that
/// there is no such space, which its member would believe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_that_fails_denies_no_member_the_space() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let f_org = Org::new(false);
    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let settings = rtk_broker::federation::FederationSettings {
        listen: site.address(),
        identity: site.cert.identity(),
        peers: vec![Peer {
            key: key.verifying_key(),
            name: "f.peers.test".into(),
            address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
            roots: vec![ca.root()],
            orgs: [f_org.id].into(),
            kt: peer_kt([f_org.id]),
            handle_domains: BTreeSet::new(),
        }],
    };
    let options = Start {
        trust: Some(vec![env.org.anchor.clone(), f_org.anchor.clone()]),
        ..Start::default()
    };
    let (a, primary, _) = counting::start_with(&env, options, Some(settings)).await;
    let mut fake = FakePeer::connect(&site, &ca, &cert, key, None).await;
    wait_peered(&a, fake.id).await;
    // The root of the partner's org is in doubt, so a device of it is refused, and the refusal goes by
    // whether it is in the space.
    let declared = rtk_identity::RootCompromiseStatement {
        org: f_org.id,
        root: f_org.root.verifying_key(),
        compromised_since: rtk_types::Timestamp::UNIX_EPOCH,
    };
    let declared = Signed::sign(declared, &f_org.root).unwrap();
    let statement = rtk_identity::OrgRootStatement::Compromise(declared);
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let told = alice.call(&OrgRootSubmit { statement }).await;
    let _: AuthorityAck = open_or_refusal(&told).unwrap();
    let (bob, stranger) = (f_org.identity(), f_org.identity());
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&bob]).await;
    let cases = [
        (&bob, true, Outcome::TargetUnavailable),
        (&stranger, true, Outcome::TargetUnavailable),
        (&stranger, false, Outcome::NotFound),
    ];
    for (id, (who, fails, expected)) in (1..).zip(cases) {
        if fails {
            primary.fail_next_register_read(space);
        }
        let home = SessionId::from_bytes(random16());
        let frame = Frame::wrap(7, &read(space)).unwrap();
        let request = forwarded(id.into(), route(fake.id, id), space, home, who, frame);
        fake.send(&request).await;
        let answer = response(&mut fake, id.into()).await;
        assert_eq!(refused(&answer[0]), expected, "request {id}");
    }
    alice.close().await;
    drop(fake);
    a.stop().await;
}

/// However many requests a partner's server leaves unanswered, it is still asked where a space is, so
/// everybody hears that one does not exist. The open requests end with the connections they came on.
async fn room_beside_the_silent(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let missing = SpaceId::from_bytes(random16());
    let seen = tokio::sync::watch::Sender::new(0);
    let story = async {
        let mut crowd = Vec::new();
        for _ in 0..3 {
            let id = env.org.identity();
            let mut client = Client::connect(a.addr, &env.ca, &id).await;
            occupy(&mut client, 64).await;
            crowd.push(client);
        }
        reaches(&seen, 192).await;
        let mut dave = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
        occupy(&mut dave, 1).await;
        let began = std::time::Instant::now();
        assert_eq!(refused(&dave.call(&read(missing)).await), Outcome::NotFound);
        assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());
        assert_eq!(*seen.borrow(), 192, "requests beyond their share wait");
        crowd.pop().unwrap().close().await;
        reaches(&seen, 193).await;
        for client in crowd {
            client.close().await;
        }
        dave.close().await;
    };
    tokio::select! {
        () = story => {}
        () = answer_no_request(&mut fake, missing, &seen) => {}
    }
    drop(fake);
    a.stop().await;
}

/// Messages into a space at a partner's server are sequenced in the order in which they were sent.
async fn order_at_a_peer(env: Env) {
    let pair = Pair::new(&env).await;
    let (alice_id, bob_id) = (env.org.identity(), pair.b_org.identity());
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    // The whole pipeline is signed before any acceptance advances the helper's head.
    let mut link = rtk_proto::ChainLink::GENESIS;
    let frames = (0..10u8)
        .map(|n| {
            let header =
                altered_header(&bob_id, space, &Spec::text(), &[n], |h| h.prev_link = link);
            link = link.next(u64::from(n) + 1, &header).unwrap();
            let sent = message_with(header, space, 1, &[n]);
            bob.corr_frame(Frame::wrap(0, &sent).unwrap())
        })
        .collect();
    let mut seqs = Vec::new();
    for corr in bob.send_frames(frames).await {
        let answer = bob.response(corr).await.unwrap();
        seqs.push(
            answer
                .open::<SendAccepted>()
                .unwrap()
                .annotation
                .statement
                .seq,
        );
    }
    assert!(seqs.is_sorted_by(|a, b| a < b), "{seqs:?}");
    alice.close().await;
    bob.close().await;
    pair.a.stop().await;
    pair.b.stop().await;
}

/// The same while the peer keeps its link and answers nothing. It is asked once about either space,
/// and never hears the name of the private one.
async fn silent_partner(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let (carol_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut carol = Client::connect(a.addr, &env.ca, &carol_id).await;
    let mut bob = Client::connect(a.addr, &env.ca, &bob_id).await;
    let private = create_space(&mut carol).await;
    let missing = SpaceId::from_bytes(random16());
    for (answers, expected) in [
        (false, Outcome::TargetUnavailable),
        (true, Outcome::NotFound),
    ] {
        for space in [private, missing] {
            let mut asked = 0;
            let frame = bob.corr_frame(Frame::wrap(0, &read(space)).unwrap());
            let corr = bob.send_frames(vec![frame]).await[0];
            let answer = {
                let answer = bob.response(corr);
                tokio::pin!(answer);
                loop {
                    tokio::select! {
                        answer = &mut answer => break answer.unwrap(),
                        question = fake.recv(WAIT) => {
                            let Some(PeerMessage::Locate { id, space: named, .. }) = question else {
                                continue;
                            };
                            asked += 1;
                            assert_ne!(named, private);
                            if answers {
                                fake.send(&PeerMessage::Located { id, relays: None }).await;
                            }
                        }
                    }
                }
            };
            assert_eq!(refused(&answer), expected);
            assert_eq!(asked, 1);
        }
    }
    carol.close().await;
    bob.close().await;
    a.stop().await;
}

/// A peer takes a message, a commit, a policy change and a read but says nothing. It may have stored
/// the first three, so the device hears that nobody knows. Once the peer's link is down, a message
/// surely did not leave, and the device hears that too.
async fn unanswered_send(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let space = SpaceId::from_bytes(random16());
    let ids = std::array::from_fn::<_, 4, _>(|_| env.org.identity());
    let send = |id: &Identity| {
        Frame::wrap(0, &message(id, space, 0, &Spec::text(), b"anybody there?")).unwrap()
    };
    let requests = [
        (send(&ids[0]), Outcome::OutcomeUnknown { reason: None }),
        (
            Frame::wrap(0, &commit(&ids[1], space, 0, Generation(1), &[], &[])).unwrap(),
            Outcome::OutcomeUnknown { reason: None },
        ),
        (
            Frame::wrap(
                0,
                &rtk_broker::wire::PolicyChange {
                    space,
                    policy: rtk_broker::SpacePolicy::new_private(ids[2].principal),
                },
            )
            .unwrap(),
            Outcome::OutcomeUnknown { reason: None },
        ),
        (
            Frame::wrap(0, &read(space)).unwrap(),
            Outcome::TargetUnavailable,
        ),
    ];
    // A delayed handshake must not consume another request's peer lookup window.
    let mut clients = Vec::new();
    for id in &ids {
        clients.push(Client::connect(a.addr, &env.ca, id).await);
    }
    let mut waiting = Vec::new();
    for (mut client, (request, expected)) in clients.into_iter().zip(requests) {
        let frame = client.corr_frame(request);
        let corr = client.send_frames(vec![frame]).await[0];
        waiting.push(async move {
            let answer = client.response_within(corr, Duration::from_secs(45)).await;
            assert_eq!(refused(&answer.unwrap()), expected);
            client
        });
    }
    let hears = async {
        let mut taken = 0;
        while taken < ids.len() {
            match fake.recv(WAIT).await {
                Some(PeerMessage::Locate { id, .. }) => {
                    let relays = Some(0);
                    fake.send(&PeerMessage::Located { id, relays }).await;
                }
                Some(PeerMessage::Request { .. }) => taken += 1,
                Some(_) => {}
                None => panic!("the link stays"),
            }
        }
        // It lives, and says nothing of what it took.
        loop {
            fake.send(&PeerMessage::Ping).await;
            fake.recv(Duration::from_secs(1)).await;
        }
    };
    let mut clients = tokio::select! {
        clients = futures::future::join_all(waiting) => clients,
        () = hears => unreachable!(),
    };
    drop(fake);
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut client = clients.remove(2);
    // The link's end closes the sessions that used it, so this is a new one.
    client.close().await;
    client = Client::connect(a.addr, &env.ca, &ids[2]).await;
    loop {
        let frame = client.corr_frame(send(&ids[2]));
        let answer = refused(&client.call_frame(frame).await);
        if answer == Outcome::TargetUnavailable {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{answer}");
    }
    a.stop().await;
}

/// The root of a peer's org is declared stolen, so nobody of it gets a new session here for now. That is
/// no word about what the device sends: an earlier try of the same bytes may have been stored.
async fn unsure_root(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let declared = Signed::sign(
        rtk_identity::RootCompromiseStatement {
            org: f_org.id,
            root: f_org.root.verifying_key(),
            compromised_since: rtk_types::Timestamp::UNIX_EPOCH,
        },
        &f_org.root,
    );
    let statement = rtk_identity::OrgRootStatement::Compromise(declared.unwrap());
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let relayed = alice.call(&OrgRootSubmit { statement }).await;
    let _: AuthorityAck = open_or_refusal(&relayed).unwrap();

    let (bob, stranger) = (f_org.identity(), f_org.identity());
    let foreigner = Org::new(false).identity();
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&bob]).await;
    // Who is not in the space hears nothing of it, also somebody of an org the peer does not speak for.
    for (id, who) in (11..).zip([&stranger, &foreigner]) {
        let route = route(fake.id, id);
        let home = SessionId::from_bytes(random16());
        let frame = Frame::wrap(7, &message(who, space, 0, &Spec::text(), b"hello?")).unwrap();
        fake.send(&forwarded(id.into(), route, space, home, who, frame))
            .await;
        let answer = response(&mut fake, id.into()).await;
        assert_eq!(refused(&answer[0]), Outcome::NotFound);
    }
    let sends = [
        Frame::wrap(7, &message(&bob, space, 0, &Spec::text(), b"again")).unwrap(),
        Frame::wrap(8, &commit(&bob, space, 0, Generation(1), &[], &[])).unwrap(),
    ];
    for (id, frame) in (1..).zip(sends) {
        let route = route(fake.id, id);
        let home = SessionId::from_bytes(random16());
        fake.send(&forwarded(id.into(), route, space, home, &bob, frame))
            .await;
        let answer = response(&mut fake, id.into()).await;
        assert_eq!(refused(&answer[0]), Outcome::TargetUnavailable);
    }
    drop(fake);
    alice.close().await;
    a.stop().await;
}

/// A broker A (the world's) pinning a scripted peer F that homes `f_org`; F connected.
async fn with_fake_peer(
    env: &Env,
    f_org: &Org,
    receive_buffer: Option<u32>,
) -> (Site, TestBroker, FakePeer) {
    with_fake_peer_options(env, f_org, receive_buffer, Start::default()).await
}

async fn with_fake_peer_options(
    env: &Env,
    f_org: &Org,
    receive_buffer: Option<u32>,
    options: Start,
) -> (Site, TestBroker, FakePeer) {
    let ca = PeerCa::new();
    let a_site = Site::main(env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(a_site.id());
    let cert = ca.issue("f.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [f_org.id].into(),
        kt: peer_kt([f_org.id]),
        handle_domains: BTreeSet::new(),
    };
    let a = a_site
        .start(
            env,
            vec![pin],
            Start {
                trust: Some(vec![env.org.anchor.clone(), f_org.anchor.clone()]),
                ..options
            },
        )
        .await;
    let fake = FakePeer::connect(&a_site, &ca, &cert, key, receive_buffer).await;
    wait_peered(&a, fake.id).await;
    (a_site, a, fake)
}

/// The peer listener takes a place for every connection before any TLS work (§4.9 edge
/// hardening on the federation listener): with one pinned peer it holds four, one of them the
/// peer's live link; once three silent connections hold the rest, another is closed at once,
/// while the link keeps working.
async fn peer_listener_bound(env: Env) {
    use tokio::io::AsyncReadExt;
    let f_org = Org::new(false);
    let (_site, a, fake) = with_fake_peer(&env, &f_org, None).await;
    let addr = a.federation_addr.unwrap();
    let mut silent = Vec::new();
    for _ in 0..3 {
        silent.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut extra = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buffer = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut buffer))
        .await
        .expect("a connection past the bound is closed at once");
    assert!(matches!(closed, Ok(0) | Err(_)));
    for stream in &mut silent {
        assert!(
            tokio::time::timeout(Duration::from_millis(100), stream.read(&mut buffer))
                .await
                .is_err(),
            "the connections within the bound are still waiting for their handshake"
        );
    }
    assert!(a.running.peered(fake.id), "the live link is unaffected");
    drop(fake);
    a.stop().await;
}

async fn dial_hello_deadline(env: Env) {
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::Message;

    let ca = PeerCa::new();
    let foreign = Org::new(false);
    let a = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b = Site::other(&env, &ca, "b.peers.test", foreign.id, "b.example").await;
    let (dialer, peer) = if a.id() < b.id() { (a, b) } else { (b, a) };
    let listener = tokio::net::TcpListener::bind(peer.address()).await.unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(
        rtk_net::tls::server_config(
            &peer.cert.identity(),
            Some(rtk_net::tls::TrustRoots::Private(vec![ca.root()])),
            std::sync::Arc::new(rtk_env::SystemClock),
        )
        .unwrap(),
    );
    let broker = dialer
        .start(&env, vec![peer.as_peer(&ca)], Pair::options(&env, &foreign))
        .await;
    let socket = tokio::time::timeout(WAIT, async {
        let (stream, _) = listener.accept().await.unwrap();
        let stream = tls.accept(stream).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
            panic!("expected the dialer's hello");
        };
        assert!(matches!(
            PeerMessage::decode(&bytes).unwrap(),
            PeerMessage::Hello(_)
        ));
        ws
    })
    .await
    .expect("first hello");
    // Hold the first connection open without answering the hello.
    tokio::time::timeout(Duration::from_secs(15), listener.accept())
        .await
        .expect("dialer did not retry")
        .unwrap();
    drop(socket);
    broker.stop().await;
}

/// A pinned peer that completes TLS but withholds the HTTP upgrade cannot outlive the
/// handshake deadline or consume tasks outside the admission bound (F2, §4.9 edge hardening).
/// Exercise both an idle TLS socket and a partial HTTP header, through the library and the
/// real binary, then prove a complete peer handshake still works and shutdown closes a stall.
async fn peer_upgrade_deadline(env: Env) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let foreign = Org::new(false);
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [foreign.id].into(),
        kt: peer_kt([foreign.id]),
        handle_domains: BTreeSet::new(),
    };
    let stalled = || async {
        // More connections than the four-place admission bound, without closing them from
        // this end: every deadline must release its socket and make its place reusable.
        let mut sockets = Vec::new();
        for attempt in 0..6 {
            let mut tls = peer_tls(&site, ca.root(), Some(&cert), None).await.unwrap();
            if attempt % 2 != 0 {
                tls.write_all(b"GET /v1/federation HTTP/1.1\r\nHost: a.peers.test\r\n")
                    .await
                    .unwrap();
            }
            let mut byte = [0];
            let ended = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut byte))
                .await
                .expect("the broker closes the stalled upgrade at its deadline");
            assert!(
                matches!(ended, Ok(0) | Err(_)),
                "socket remains open: {ended:?}"
            );
            sockets.push(tls);
        }
    };
    let broker = site
        .start(
            &env,
            vec![pin.clone()],
            Start {
                limits: rtk_broker::config::Limits {
                    handshake_timeout_ms: 500,
                    ..Start::default().limits
                },
                trust: Some(vec![env.org.anchor.clone(), foreign.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let baseline = broker.running.tasks();
    stalled().await;
    tokio::time::timeout(WAIT, async {
        while broker.running.tasks() != baseline {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("no HTTP task outlives its timed-out inbound connection");
    let fake = FakePeer::connect(&site, &ca, &cert, key.clone(), None).await;
    wait_peered(&broker, fake.id).await;
    drop(fake);
    broker.stop().await;

    let config = site.config(
        &env,
        &ca,
        &[pin],
        &[&env.org.anchor, &foreign.anchor],
        "handshake_timeout_ms = 500",
    );
    common::carry_tenure(&env.path(&site.stores.state), config.parent().unwrap());
    let process = Process::spawn(&config, None, false).await;
    stalled().await;
    let fake = FakePeer::connect(&site, &ca, &cert, key, None).await;
    drop(fake);
    let mut tls = peer_tls(&site, ca.root(), Some(&cert), None).await.unwrap();
    process.stop().await;
    let ended = tokio::time::timeout(WAIT, tls.read(&mut [0]))
        .await
        .expect("shutdown closes a stalled upgrade too");
    assert!(matches!(ended, Ok(0) | Err(_)));
}

/// A question to a peer (here a handle lookup through the peer hosting its domain) waits for
/// the answer only while the link that carried it is up: when a peer that left it unanswered
/// drops the link, the asker learns at once that the log is unavailable.
async fn unanswered_question(env: Env) {
    let ca = PeerCa::new();
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let f_org = Org::new(false);
    let key = FakePeer::key_below(a_site.id());
    let cert = ca.issue("f.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [f_org.id].into(),
        kt: peer_kt([f_org.id]),
        handle_domains: ["f.example".to_owned()].into(),
    };
    let a = a_site
        .start(
            &env,
            vec![pin],
            Start {
                trust: Some(vec![env.org.anchor.clone(), f_org.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let mut fake = FakePeer::connect(&a_site, &ca, &cert, key, None).await;
    wait_peered(&a, fake.id).await;

    let https = Https::new(a.addr, &env.ca);
    let baseline = https
        .request(
            "POST",
            "/v1/kt/lookup",
            rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Principal(
                rtk_types::PrincipalId::from_bytes(random16()),
            ))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(baseline.status, 404);
    let ask = || {
        let https = Https::new(a.addr, &env.ca);
        tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let reply = https
                .request(
                    "POST",
                    "/v1/kt/lookup",
                    rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Handle("eve@f.example".into()))
                        .unwrap(),
                    &[],
                )
                .await;
            (reply, started.elapsed())
        })
    };
    let asked = ask();
    let Some(PeerMessage::Lookup { id, .. }) = fake.recv(WAIT).await else {
        panic!("the hosting peer must receive the question")
    };
    fake.send(&PeerMessage::Found { id, response: None }).await;
    let (missing, _) = tokio::time::timeout(WAIT, asked).await.unwrap().unwrap();
    assert_eq!(missing.status, 404);
    assert_eq!(missing.body, baseline.body);
    let asked = ask();
    let Some(PeerMessage::Lookup { id, .. }) = fake.recv(WAIT).await else {
        panic!("the peer must receive the repeated question")
    };
    fake.send(&PeerMessage::LookupUnavailable { id }).await;
    let (unavailable, _) = tokio::time::timeout(WAIT, asked).await.unwrap().unwrap();
    assert_eq!(unavailable.status, 503);
    let asked = ask();
    assert!(matches!(
        fake.recv(WAIT).await,
        Some(PeerMessage::Lookup { .. })
    ));
    drop(fake);
    let (reply, waited) = tokio::time::timeout(WAIT, asked).await.unwrap().unwrap();
    assert_eq!(reply.status, 503);
    assert_eq!(reply.body, unavailable.body);
    assert!(
        waited < Duration::from_secs(10),
        "the asker stopped waiting with the link, after {waited:?}"
    );
    a.stop().await;
}

/// A peer that links again replaces its old link. The old one ends later, and a question that was
/// asked over the new one meanwhile is still answered.
async fn question_after_replacement(env: Env) {
    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let org = Org::new(false);
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [org.id].into(),
        kt: peer_kt([org.id]),
        handle_domains: ["f.example".to_owned()].into(),
    };
    let options = Start {
        trust: Some(vec![env.org.anchor.clone(), org.anchor.clone()]),
        ..Start::default()
    };
    let broker = site.start(&env, vec![pin], options).await;
    let old = FakePeer::connect(&site, &ca, &cert, key.clone(), None).await;
    wait_peered(&broker, old.id).await;
    let mut new = FakePeer::connect(&site, &ca, &cert, key, None).await;
    wait_peered(&broker, new.id).await;
    let https = Https::new(broker.addr, &env.ca);
    let asked = tokio::spawn(async move {
        let name = rtk_kt::LookupIdentifier::Handle("eve@f.example".into());
        let body = rtk_codec::to_vec(&name).unwrap();
        https.request("POST", "/v1/kt/lookup", body, &[]).await
    });
    let id = loop {
        match new
            .recv(WAIT)
            .await
            .expect("the new link gets the question")
        {
            PeerMessage::Lookup { id, .. } => break id,
            _ => continue,
        }
    };
    drop(old);
    // Long enough for the broker to see that socket close.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!asked.is_finished(), "the question outlives the old link");
    new.send(&PeerMessage::Found { id, response: None }).await;
    // An answer was taken: a link that ends gives 503 instead.
    let reply = tokio::time::timeout(WAIT, asked).await.unwrap().unwrap();
    assert_eq!(reply.status, 404);
    drop(new);
    broker.stop().await;
}

/// No revocation is lost on a link that stays up (§18.6): with the link backed up by a peer that
/// stopped reading, more revocations than the priority lane holds are committed; the one that
/// finds the lane full resets the link, and when the peer links up again every revocation of
/// the homed principal is sent to it.
async fn priority_lane_full(env: Env) {
    let f_org = Org::new(false);
    let ca = PeerCa::new();
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(a_site.id());
    let cert = ca.issue("f.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [f_org.id].into(),
        kt: peer_kt([f_org.id]),
        handle_domains: BTreeSet::new(),
    };
    let a = a_site
        .start(
            &env,
            vec![pin],
            Start {
                trust: Some(vec![env.org.anchor.clone(), f_org.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let mut fake = FakePeer::connect(&a_site, &ca, &cert, key.clone(), Some(4_096)).await;
    wait_peered(&a, fake.id).await;
    let alice_id = env.org.identity();
    let dave = f_org.identity();
    let erin_id = env.org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut erin = Client::connect(a.addr, &env.ca, &erin_id).await;
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&dave]).await;
    let resume = Frame::wrap(
        7,
        &SessionResume {
            cursors: vec![Cursor {
                space,
                after: Seq(0),
            }],
        },
    )
    .unwrap();
    fake.send(&forwarded(
        1,
        route(fake.id, 1),
        space,
        SessionId::from_bytes(random16()),
        &dave,
        resume,
    ))
    .await;
    assert!(response(&mut fake, 1).await[0].open::<Accepted>().is_ok());

    // The peer stops reading; the link backs up.
    let body = vec![0x5a; 64 * 1024];
    for _ in 0..480 {
        send_text(&mut alice, space, 1, &body).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    const REVOKED: usize = 300;
    let mut revoked = BTreeSet::new();
    // One of them is a removal in the principal's journal, which nothing else announces.
    let spare = rtk_types::DeviceId::from_bytes(random16());
    let submit = remove_device(&erin_id, spare);
    revoked.insert(spare);
    open_or_refusal::<IdentityReceipt>(&erin.call(&submit).await).unwrap();
    for _ in 1..REVOKED {
        let spare = rtk_types::DeviceId::from_bytes(random16());
        let revoke = RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: erin_id.principal,
                device: spare,
            },
            compromised_since: None,
            requested_at: now(),
        };
        open_or_refusal::<AuthorityAck>(&erin.call(&revoke).await).unwrap();
        revoked.insert(spare);
    }
    let deadline = tokio::time::Instant::now() + WAIT;
    while a.running.peered(fake.id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the revocation that found the lane full reset the link"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(fake);

    // The peer links up again: it gets every one of them.
    let mut fake = FakePeer::connect(&a_site, &ca, &cert, key, None).await;
    let mut replayed = BTreeSet::new();
    while replayed.len() < REVOKED {
        match fake.recv(WAIT).await {
            Some(PeerMessage::Authority {
                event,
                issuer,
                credential,
                ..
            }) => {
                let issuer = issuer.expect("replay carries the root-certified issuer");
                credential.verify(&issuer.key).unwrap();
                if let AuthorityEvent::Revocation {
                    target: RevocationTarget::Device { device, .. },
                    ..
                } = *event
                {
                    replayed.insert(device);
                }
            }
            Some(_) => {}
            None => panic!("{} of {REVOKED} revocations replayed", replayed.len()),
        }
    }
    assert_eq!(replayed, revoked);
    alice.close().await;
    erin.close().await;
    a.stop().await;
}

/// A peer's revocation is checked against the principal's credential as of the credential's
/// issuance (§18.6): a revocation only takes authority away, so one whose credential has since
/// expired still commits at the receiving broker.
async fn expired_credential(env: Env) {
    let f_org = Org::new(false);
    let (_a_site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let principal = f_org.identity().principal;
    let issued = now()
        .checked_sub(rtk_types::DurationMs::from_hours(48))
        .unwrap();
    let expired = now()
        .checked_sub(rtk_types::DurationMs::from_hours(24))
        .unwrap();
    let credential = f_org.credential_between(principal, issued, expired);
    let event = AuthorityEvent::Revocation {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Principal(principal),
        compromised_since: None,
        at: now(),
    };
    fake.send(&PeerMessage::Authority {
        issuer: None,
        route: route(fake.id, 9),
        credential: Box::new(credential),
        event: Box::new(event),
    })
    .await;
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&Scope::Principal(principal)).unwrap());
    let deadline = tokio::time::Instant::now() + WAIT;
    while env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            std::slice::from_ref(&scope),
        )
        .await
        < 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the revocation committed despite its expired credential"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(fake);
    a.stop().await;
}

/// A request for `space` the scripted peer forwards for `origin`'s home session `home`.
fn forwarded(
    id: u64,
    route: Route,
    space: SpaceId,
    home: SessionId,
    origin: &Identity,
    frame: Frame,
) -> PeerMessage {
    PeerMessage::Request {
        id,
        route,
        space,
        session: home,
        origin: Box::new(Origin {
            forwarders: Vec::new(),
            certificate: origin.certificate.clone(),
            credential: origin.credential.clone(),
            probationary: false,
            authorities: Vec::new(),
        }),
        frame,
    }
}

fn route(from: BrokerId, message: u8) -> Route {
    Route {
        message: [message; 32],
        path: vec![from],
        hops_left: MAX_HOPS,
    }
}

/// The frames of the response to request `id`, skipping anything else the broker sends.
async fn response(fake: &mut FakePeer, id: u64) -> Vec<Frame> {
    response_keeping(fake, id, &mut Vec::new()).await
}

/// [`response`], keeping the deliveries that arrive meanwhile in `delivered`.
async fn response_keeping(
    fake: &mut FakePeer,
    id: u64,
    delivered: &mut Vec<PeerMessage>,
) -> Vec<Frame> {
    loop {
        match fake.recv(WAIT).await {
            Some(PeerMessage::Response {
                id: answered,
                frames,
            }) if answered == id => {
                return frames;
            }
            Some(message @ PeerMessage::Deliver { .. }) => delivered.push(message),
            Some(_) => {}
            None => panic!("no response to request {id}"),
        }
    }
}

/// Read for `wait`; panic if any response to one of `ids` arrives.
async fn unanswered(fake: &mut FakePeer, ids: &[u64], wait: Duration) {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match fake.recv(remaining).await {
            Some(PeerMessage::Response { id, .. }) if ids.contains(&id) => {
                panic!("request {id} was answered")
            }
            Some(_) => {}
            None => return,
        }
    }
}

fn kt_entry(id: &Identity) -> rtk_kt::KtEntry {
    rtk_kt::KtEntry {
        principal: id.principal,
        devices: vec![id.certificate.statement.clone()],
        custodian_keys: Vec::new(),
        credentials: vec![id.credential.statement.clone()],
        controller_set: None,
        attributes: Vec::new(),
    }
}

fn revoke_device(principal: &Identity, device: &Identity) -> RevokeSubmit {
    RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: principal.principal,
            device: device.device,
        },
        compromised_since: None,
        requested_at: now(),
    }
}

/// `signer`'s record in its principal's journal that `device` is removed.
fn remove_device(signer: &Identity, device: rtk_types::DeviceId) -> IdentitySubmit {
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: signer.principal,
        device,
        removed_at: now(),
    };
    let removed = rtk_identity::DeviceSetChange::Removed {
        removal: Signed::sign(removal, &signer.key).unwrap(),
        signer: signer.key.verifying_key(),
    };
    let record = rtk_identity::IdentityRecord::DeviceSet(removed);
    IdentitySubmit {
        event: rtk_identity::IdentityEvent::Record(record)
            .to_authority()
            .unwrap(),
        authority: None,
    }
}

/// The authority-journal entries of `principal`'s scope in `stores`.
async fn principal_events(env: &Env, stores: &Stores, principal: &Identity) -> i64 {
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&Scope::Principal(principal.principal)).unwrap());
    env.query_count_in(
        stores,
        Db::Authority,
        "SELECT count(*) FROM journal_entries WHERE scope = $1",
        &[scope],
    )
    .await
}

/// Wait until `principal`'s scope in `stores` holds `count` authority events; how long it took.
async fn await_events(env: &Env, stores: &Stores, principal: &Identity, count: i64) -> Duration {
    let started = tokio::time::Instant::now();
    while principal_events(env, stores, principal).await < count {
        assert!(started.elapsed() < WAIT, "the revocation reached the peer");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    started.elapsed()
}

/// Brokers of two orgs peer through pinned keys, CA and org roots (TRN-5-FED, FED-18.1-PEERING):
/// Alice (homed at A) and Bob (homed at B) share a space A sequences; each one's messages reach
/// the other, and every item carries A's signed annotation. Bob cannot bypass his home broker.
/// A peer without a client certificate, with one from another CA, or with a hello signed by a
/// key no one pinned is refused.
async fn cross_org_space(env: Env) {
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    assert_eq!(
        Client::establish(pair.a.addr, &env.ca, &bob_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted),
        "a principal a peer homes connects to its home broker"
    );

    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let from_alice = send_text(&mut alice, space, 1, b"from alice").await;
    let seq = from_alice.annotation.statement.seq.0;
    let got = items_through(&mut bob, seq, WAIT).await;
    assert_seqs(&got, &pair.a.key, &[seq]);
    assert_eq!(got[0].body().unwrap(), b"from alice");
    assert!(
        got[0].annotation().verify(&pair.b.key).is_err(),
        "the one sequencer annotates, not the home broker"
    );

    let from_bob = send_text(&mut bob, space, 1, b"from bob").await;
    from_bob
        .annotation
        .verify(&pair.a.key)
        .expect("sequenced by A");
    let bob_seq = from_bob.annotation.statement.seq.0;
    assert_eq!(bob_seq, seq + 1);
    for client in [&mut alice, &mut bob] {
        let got = items_through(client, bob_seq, WAIT).await;
        let last = got.last().expect("Bob's message arrives");
        assert_eq!(last.seq(), bob_seq);
        assert_eq!(last.body().unwrap(), b"from bob");
        last.annotation().verify(&pair.a.key).unwrap();
    }
    assert!(added < seq);

    // No client certificate: the TLS handshake or the upgrade fails.
    let refused = match peer_tls(&pair.a_site, pair.ca.root(), None, None).await {
        Err(_) => true,
        Ok(tls) => upgrades(&pair.a_site, tls).await.is_none(),
    };
    assert!(refused, "a peer without client authentication is refused");
    // A certificate from a CA the broker does not pin.
    let stranger = PeerCa::new().issue("x.peers.test");
    let refused = match peer_tls(&pair.a_site, pair.ca.root(), Some(&stranger), None).await {
        Err(_) => true,
        Ok(tls) => upgrades(&pair.a_site, tls).await.is_none(),
    };
    assert!(
        refused,
        "a client certificate from an unpinned CA is refused"
    );
    // The pinned CA's certificate, but a broker key no one pinned: no hello comes back.
    let unpinned = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let cert = pair.ca.issue("x.peers.test");
    assert!(
        FakePeer::try_connect(&pair.a_site, &pair.ca, &cert, unpinned, None)
            .await
            .is_none(),
        "a hello signed by an unpinned key ends the link"
    );

    alice.close().await;
    bob.close().await;
    pair.stop().await;
}

/// §18.4. Alice is one of three administrators, and the other two are the partner's. While the two
/// servers are apart, those two can appoint a successor, so Alice's server issues no claim and no grant.
/// Messages go on, and so does a space whose administrators are all on this side.
async fn side_without_quorum(env: Env) {
    let Pair {
        ca,
        a_site,
        b_site,
        b_org,
        a,
        b,
    } = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut theirs = Vec::new();
    for id in [b_org.identity(), b_org.identity()] {
        theirs.push(Client::connect(b.addr, &env.ca, &id).await);
    }
    let administrators = |principals: BTreeSet<_>| {
        let mut policy = SpacePolicy::new_private(alice_id.principal);
        for principal in &principals {
            let owner = policy.assignments[&alice_id.principal].clone();
            policy.assignments.insert(*principal, owner);
        }
        policy.succession = Some(Plan {
            origin: a.key,
            brokers: [b_site.id()].into(),
            group: Some(AdministratorVote {
                required: principals.len() / 2 + 1,
                principals,
            }),
            pair: None,
        });
        policy
    };
    let all: BTreeSet<_> = theirs.iter().map(|client| client.id.principal).collect();
    let all = all.into_iter().chain([alice_id.principal]).collect();
    let shared = administrators(all);
    let own = administrators([alice_id.principal].into());
    let mut spaces = Vec::new();
    for policy in [shared, own] {
        let space = SpaceId::from_bytes(random16());
        let create = SpaceCreate {
            space,
            epoch: 0,
            policy,
            retention: None,
        };
        open_or_refusal::<SpaceCreated>(&alice.call(&create).await).unwrap();
        let ids: Vec<_> = theirs.iter().map(|client| client.id.clone()).collect();
        let added = add_members(&mut alice, space, 0, &ids.iter().collect::<Vec<_>>()).await;
        for client in &mut theirs {
            known_to(&b, client, space, a.id).await;
        }
        spaces.push((space, Seq(added)));
    }
    let [(shared, in_shared), (own, in_own)] = spaces[..] else {
        unreachable!()
    };
    request_and_claim(&mut alice, shared, EffectClass::E1).await;
    assert_eq!(grants(&mut alice, shared, in_shared).await, Ok(()));

    for client in theirs {
        client.close().await;
    }
    b.stop().await;
    let apart = tokio::time::Instant::now();
    while grants(&mut alice, shared, in_shared).await.is_ok() {
        assert!(apart.elapsed() < WAIT, "the partner was not missed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        grants(&mut alice, shared, in_shared).await,
        Err(Outcome::Fenced)
    );
    let spec = Spec::request(EffectClass::E1);
    let asked = message(&alice_id, shared, 1, &spec, b"a request is a message");
    open_or_refusal::<SendAccepted>(&alice.call(&asked).await).unwrap();
    let before = sender_head(shared, &alice_id);
    let claim = Spec::claim(spec.request, StateChange::Claim, Generation(1));
    let claimed = message(&alice_id, shared, 1, &claim, b"mine");
    let refused = open_or_refusal::<SendAccepted>(&alice.call(&claimed).await);
    assert_eq!(refused.err(), Some(Outcome::Fenced));
    rewind_sender(shared, &alice_id, before);
    send_text(&mut alice, shared, 1, b"still talking").await;
    request_and_claim(&mut alice, own, EffectClass::E1).await;
    assert_eq!(grants(&mut alice, own, in_own).await, Ok(()));

    // The partner is back, and the same request can be claimed.
    let b = b_site
        .start(&env, vec![a_site.as_peer(&ca)], Pair::options(&env, &b_org))
        .await;
    wait_peered(&a, b_site.id()).await;
    let claimed = message(&alice_id, shared, 1, &claim, b"mine");
    open_or_refusal::<SendAccepted>(&alice.call(&claimed).await).unwrap();
    assert_eq!(grants(&mut alice, shared, in_shared).await, Ok(()));
    alice.close().await;
    a.stop().await;
    b.stop().await;
}

/// `home` vouches for `client`, whom it homes, as a member of `space` at `sequencer`, which knows
/// then whose people they are (§18.2).
async fn known_to(home: &TestBroker, client: &mut Client, space: SpaceId, sequencer: BrokerId) {
    let id = client.id.clone();
    let named = rtk_kt::LookupIdentifier::Principal(id.principal);
    let entry = kt_entry_of(id.principal, &id.credential, &[&id.certificate]);
    home.running.kt_append(named, entry).await;
    upgrade_journal(client, &id, space, sequencer).await;
}

/// Whether the sequencer of `space` lets `client`, which read up to `applied`, issue a grant.
async fn grants(client: &mut Client, space: SpaceId, applied: Seq) -> Result<(), Outcome> {
    let asked = client.call(&GrantFence { space, applied }).await;
    open_or_refusal::<Accepted>(&asked).map(|_| ())
}

/// Alice, connected to her home broker, published in KT there and with one identity event
/// journaled: her journal as her own devices read it.
async fn journaled(env: &Env, alice: &mut Client, alice_id: &Identity) -> IdentityLog {
    let _: KtPublished = open_or_refusal(
        &alice
            .call(&KtPublish {
                publication: env.org.sign_kt(KtPublication {
                    org: env.org.id,
                    entry: kt_entry_of(
                        alice_id.principal,
                        &alice_id.credential,
                        &[&alice_id.certificate],
                    ),
                    previous: None,
                    journal: 0,
                    issued_at: now(),
                }),
            })
            .await,
    )
    .unwrap();
    let event = AuthorityEvent::ControllerVeto(SignedControllerStatement {
        statement: ControllerStatement {
            principal: alice_id.principal,
            body: ControllerStatementBody::Veto { change: [9; 32] },
            signed_at: now(),
        },
        signatures: Vec::new(),
    });
    let _: IdentityReceipt = open_or_refusal(
        &alice
            .call(&IdentitySubmit {
                event,
                authority: None,
            })
            .await,
    )
    .unwrap();
    let own: IdentityLog = open_or_refusal(
        &alice
            .call(&IdentityLogRead {
                principal: alice_id.principal,
                after: 0,
                authority: None,
                space: None,
                org: None,
            })
            .await,
    )
    .unwrap();
    assert_eq!(own.entries.len(), 1);
    own
}

/// The key `reader`'s broker, whose key is `home`, signs in its peer directory for `org`'s
/// principals.
async fn directory_key(reader: &mut Client, home: &VerifyingKey, org: OrgId) -> VerifyingKey {
    let result: PeerDirectoryResult =
        open_or_refusal(&reader.call(&PeerDirectoryRead {}).await).unwrap();
    result
        .directory
        .verify(home)
        .unwrap()
        .peers
        .iter()
        .find(|peer| peer.orgs.contains(&org))
        .unwrap()
        .key
}

/// A read of `alice`'s journal through `space`, naming her org or not.
fn through(alice: &Identity, space: SpaceId, org: Option<OrgId>) -> IdentityLogRead {
    IdentityLogRead {
        principal: alice.principal,
        after: 0,
        authority: None,
        space: Some(space),
        org,
    }
}

/// A member homed at a peer reads another principal's identity journal through a space they
/// share, whichever of their brokers sequences it (§4.6, §12.9, §18.1, §18.2): the read goes to
/// the space's sequencer over the federation link, as every request for the space does, and the
/// sequencer authorizes it against the space's roster. A sequencer that homes the principal
/// serves its journal; one that does not asks the peer pinned for the org the read names, which
/// serves it with its own receipts, and refuses as unavailable a read that names no org. The
/// member's broker names that peer's key for the org in the peer directory it signs. Alice has
/// no device connected when Bob reads.
async fn member_journal_reads(env: Env) {
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let org = Some(env.org.id);
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    let (at_a, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let at_b = create_space(&mut bob).await;
    // A pre-consent-metadata admission: the old conforming endpoint carried admission
    // evidence inside MLS, but the broker's persisted roster has no consent at all.
    let mut legacy = commit(&bob_id, at_b, 0, Generation(1), &[&alice_id], &[]);
    legacy.consents.clear();
    open_or_refusal::<SendAccepted>(&bob.call(&legacy).await).unwrap();
    assert_eq!(
        refused(&bob.call(&through(&alice_id, at_b, org)).await),
        Outcome::NotFound,
        "a legacy roster alone grants no peer entitlement"
    );
    let forged = Signed::sign(
        rtk_broker::identity_admission::JournalPermission {
            home: None,
            principal: alice_id.principal,
            org: env.org.id,
            device: alice_id.device,
            space: at_b,
            sequencer: pair.b_site.id(),
            expires: now().saturating_add(rtk_types::DurationMs::from_hours(1)),
            consent: None,
        },
        &alice_id.key,
    )
    .unwrap();
    assert!(
        open_or_refusal::<rtk_broker::wire::IdentityMembershipAccepted>(
            &bob.call(&rtk_broker::wire::IdentityMembership { permission: forged })
                .await
        )
        .is_err(),
        "an admitted reader cannot upgrade another principal's leaf"
    );
    upgrade_journal(&mut alice, &alice_id, at_b, pair.b_site.id()).await;
    alice.close().await;
    let a_key = directory_key(&mut bob, &pair.b.key, env.org.id).await;
    assert_eq!(a_key, pair.a.key);

    // A space A sequences: Bob's read goes from B to A, which homes Alice.
    let read: IdentityLog =
        open_or_refusal(&bob.call(&through(&alice_id, at_a, org)).await).unwrap();
    assert_eq!(read, own);
    read.entries[0].receipt.verify(&a_key).unwrap();
    // A principal homed at B outside the space reads nothing through it.
    let carol_id = pair.b_org.identity();
    let mut carol = Client::connect(pair.b.addr, &env.ca, &carol_id).await;
    assert_eq!(
        refused(&carol.call(&through(&alice_id, at_a, org)).await),
        Outcome::NotFound
    );
    carol.close().await;

    // A space B sequences: B holds the roster and asks A for Alice's journal.
    let read: IdentityLog =
        open_or_refusal(&bob.call(&through(&alice_id, at_b, org)).await).unwrap();
    assert_eq!(read, own);
    read.entries[0].receipt.verify(&a_key).unwrap();
    assert_eq!(
        refused(&bob.call(&through(&alice_id, at_b, None)).await),
        Outcome::TargetUnavailable
    );
    // Removing the originally consenting leaf keeps access through another real leaf of
    // the principal. Removing its last leaf ends the entitlement; legacy re-admission must
    // upgrade again instead of inheriting the ended membership's receipt.
    let other = env.org.device_of(alice_id.principal);
    add_members(&mut bob, at_b, 1, &[&other]).await;
    pair.a
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(alice_id.principal),
            kt_entry_of(
                alice_id.principal,
                &alice_id.credential,
                &[&alice_id.certificate, &other.certificate],
            ),
        )
        .await;
    let mut other_client = Client::connect(pair.a.addr, &env.ca, &other).await;
    upgrade_journal(&mut other_client, &other, at_b, pair.b_site.id()).await;
    other_client.close().await;
    open_or_refusal::<SendAccepted>(
        &bob.call(&commit(
            &bob_id,
            at_b,
            2,
            Generation(1),
            &[],
            &[alice_id.device],
        ))
        .await,
    )
    .unwrap();
    assert_eq!(
        open_or_refusal::<IdentityLog>(&bob.call(&through(&alice_id, at_b, org)).await),
        Ok(own)
    );
    open_or_refusal::<SendAccepted>(
        &bob.call(&commit(
            &bob_id,
            at_b,
            3,
            Generation(1),
            &[],
            &[other.device],
        ))
        .await,
    )
    .unwrap();
    add_members(&mut bob, at_b, 4, &[&alice_id]).await;
    assert_eq!(
        refused(&bob.call(&through(&alice_id, at_b, org)).await),
        Outcome::NotFound
    );
    bob.close().await;
    pair.stop().await;
}

/// The principal's home broker is neither the reader's nor the space's sequencer (§4.6, §18.1,
/// §18.2): A homes Alice, B homes Bob, and C homes Carol and sequences the space the three
/// share. Bob's read of Alice's journal goes from B to C, which holds the roster; C asks A,
/// which homes Alice; A's receipts reach Bob, and the peer directory B signs names A's key for
/// Alice's org. Carol, homed at the sequencer, reads it the same way, and Dave, homed at B
/// outside the space, reads nothing. Alice has no device connected, and A restarted after her
/// admission.
async fn member_journal_reads_across_three_brokers(env: Env) {
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let c_org = Org::new(false);
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", b_org.id, "b.example").await;
    let c_site = Site::other(&env, &ca, "c.peers.test", c_org.id, "c.example").await;
    let options = || Start {
        trust: Some(vec![
            env.org.anchor.clone(),
            b_org.anchor.clone(),
            c_org.anchor.clone(),
        ]),
        ..Start::default()
    };
    let a = a_site
        .start(
            &env,
            vec![b_site.as_peer(&ca), c_site.as_peer(&ca)],
            options(),
        )
        .await;
    let b = b_site
        .start(
            &env,
            vec![a_site.as_peer(&ca), c_site.as_peer(&ca)],
            options(),
        )
        .await;
    let c = c_site
        .start(
            &env,
            vec![a_site.as_peer(&ca), b_site.as_peer(&ca)],
            options(),
        )
        .await;
    for (broker, peers) in [
        (&a, [b_site.id(), c_site.id()]),
        (&b, [a_site.id(), c_site.id()]),
        (&c, [a_site.id(), b_site.id()]),
    ] {
        for peer in peers {
            wait_peered(broker, peer).await;
        }
    }
    let alice_id = env.org.identity();
    let bob_id = b_org.identity();
    let carol_id = c_org.identity();
    let org = Some(env.org.id);
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(c.addr, &env.ca, &carol_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    let (space, _) = space_with(&mut carol, &mut [&mut alice, &mut bob]).await;
    upgrade_journal(&mut alice, &alice_id, space, c_site.id()).await;
    alice.close().await;
    a.stop().await;
    let a = a_site
        .start(
            &env,
            vec![b_site.as_peer(&ca), c_site.as_peer(&ca)],
            options(),
        )
        .await;
    for (broker, peer) in [
        (&a, b_site.id()),
        (&a, c_site.id()),
        (&b, a_site.id()),
        (&c, a_site.id()),
    ] {
        wait_peered(broker, peer).await;
    }

    // Naming the second partner cannot reroute the first partner's receipt.
    assert_eq!(
        refused(&bob.call(&through(&alice_id, space, Some(b_org.id))).await),
        Outcome::TargetUnavailable
    );
    let a_key = directory_key(&mut bob, &b.key, env.org.id).await;
    assert_eq!(a_key, a.key);
    let read: IdentityLog =
        open_or_refusal(&bob.call(&through(&alice_id, space, org)).await).unwrap();
    assert_eq!(read, own);
    read.entries[0].receipt.verify(&a_key).unwrap();
    assert_eq!(
        refused(&bob.call(&through(&alice_id, space, None)).await),
        Outcome::TargetUnavailable
    );
    let read: IdentityLog =
        open_or_refusal(&carol.call(&through(&alice_id, space, org)).await).unwrap();
    assert_eq!(read, own);
    read.entries[0]
        .receipt
        .verify(&directory_key(&mut carol, &c.key, env.org.id).await)
        .unwrap();
    let dave_id = b_org.identity();
    let mut dave = Client::connect(b.addr, &env.ca, &dave_id).await;
    assert_eq!(
        refused(&dave.call(&through(&alice_id, space, org)).await),
        Outcome::NotFound
    );
    dave.close().await;
    bob.close().await;
    carol.close().await;
    a.stop().await;
    b.stop().await;
    c.stop().await;
}

/// A pinned, current peer reads the journal of a principal a broker homes only for a space a
/// device of the principal consented to join (§4.3, §18.2): before trusting the peer's word for
/// the space's roster, the home broker needs the join-consent a device of the principal signed
/// for that space, with a key the principal's KT entry there lists. F, a scripted peer of an
/// unrelated org, asks A for Alice's journal through a space it invented, for a reader that does
/// not exist, and gets the uniform not-found; so it does with Alice's own consent to another
/// space, with a consent to the invented space from a device of Alice's that her KT entry does
/// not list, with a consent another key signed under her listed certificate, and for Erin, homed
/// at A, with Alice's consent. With Alice's consent to the space F sequences, F gets her page,
/// its progress signed by A, although no device of hers ever reached F. A remembers that F
/// showed it: F's next read through that space needs no evidence, while the invented space still
/// gets not-found.
async fn journal_reads_need_a_consent_to_the_space(env: Env) {
    let f_org = Org::new(false);
    let (_a_site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let alice_id = env.org.identity();
    let erin_id = env.org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut erin = Client::connect(a.addr, &env.ca, &erin_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    journaled(&env, &mut erin, &erin_id).await;
    alice.close().await;
    erin.close().await;
    let invented = SpaceId::from_bytes(random16());
    let joined = SpaceId::from_bytes(random16());
    let nobody = f_org.identity().principal;
    let inviter = f_org.identity().principal;
    // `device`'s consent to `space`, presented with `certificate`.
    let evidence = |certificate: &Identity, device: &Identity, space| JoinEvidence {
        certificate: certificate.certificate.clone(),
        consent: join_consent(device, space, inviter),
    };
    // A device of Alice's, self-certified, that her KT entry at A does not list.
    let unlisted = env.org.device_of(alice_id.principal);
    async fn ask(
        fake: &mut FakePeer,
        id: u64,
        principal: rtk_types::PrincipalId,
        space: SpaceId,
        reader: rtk_types::PrincipalId,
        evidence: Vec<JoinEvidence>,
    ) -> PeerMessage {
        fake.send(&PeerMessage::JournalRead {
            id,
            principal,
            after: 0,
            space,
            reader,
            evidence,
        })
        .await;
        loop {
            match fake.recv(WAIT).await.expect("A answers") {
                answer @ PeerMessage::Journal { id: answered, .. } if answered == id => {
                    return answer;
                }
                _ => {}
            }
        }
    }
    let not_found = |id| PeerMessage::Journal {
        id,
        page: None,
        refused: Some(Outcome::NotFound),
    };
    let alice = alice_id.principal;
    let refusals = [
        (alice, invented, vec![]),
        (
            alice,
            invented,
            vec![evidence(&alice_id, &alice_id, joined)],
        ),
        (
            alice,
            invented,
            vec![evidence(&unlisted, &unlisted, invented)],
        ),
        (
            alice,
            invented,
            vec![evidence(&alice_id, &unlisted, invented)],
        ),
        (
            erin_id.principal,
            joined,
            vec![evidence(&alice_id, &alice_id, joined)],
        ),
    ];
    for (id, (principal, space, evidence)) in (1..).zip(refusals) {
        assert_eq!(
            ask(&mut fake, id, principal, space, nobody, evidence).await,
            not_found(id),
            "read {id} is refused"
        );
    }

    // A captured invitation, including one naming this very peer, never proves admission.
    for (id, evidence) in [
        (10, vec![evidence(&alice_id, &alice_id, joined)]),
        (11, vec![]),
    ] {
        assert_eq!(
            ask(&mut fake, id, alice, joined, nobody, evidence).await,
            not_found(id)
        );
    }
    assert!(!own.entries.is_empty());
    assert_eq!(
        ask(&mut fake, 12, alice, invented, nobody, vec![]).await,
        not_found(12)
    );
    a.stop().await;
}

/// A member reads the journal of a principal that was admitted to the space and lost every
/// device before it ever used it (§4.6 total loss, §4.3, §18.1): Bob, homed at B, creates a space
/// at B and admits Alice, homed at A, with the join-consent her device signed for it, which a
/// commit carries for each device it adds; a consent another key signed, one for another space,
/// or one too many is refused. Alice's device never reaches the space, and no device of hers is
/// connected. Bob's read goes to B, which holds the roster and gives A what admitted her device;
/// A serves her journal. After A restarts on a primary store older than that read, restored
/// from its journals, Bob reads it again: A needs nothing it saw before.
async fn member_reads_before_first_use(env: Env) {
    let mut pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let org = Some(env.org.id);
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    alice.close().await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut bob).await;
    let other = SpaceId::from_bytes(random16());
    for (consents, outcome) in [
        (
            vec![join_consent(&bob_id, space, bob_id.principal)],
            Outcome::SignatureInvalid,
        ),
        (
            vec![join_consent(&alice_id, other, bob_id.principal)],
            Outcome::SignatureInvalid,
        ),
        (
            vec![
                join_consent(&alice_id, space, bob_id.principal),
                join_consent(&alice_id, space, bob_id.principal),
            ],
            Outcome::Malformed,
        ),
    ] {
        let mut wrong = commit(&bob_id, space, 0, Generation(1), &[&alice_id], &[]);
        wrong.consents = consents;
        assert_eq!(refused(&bob.call(&wrong).await), outcome);
    }
    let accepted = bob
        .call(&permitted_commit(
            &bob_id,
            &alice_id,
            space,
            0,
            pair.b_site.id(),
        ))
        .await;
    open_or_refusal::<SendAccepted>(&accepted).unwrap();
    let a_key = directory_key(&mut bob, &pair.b.key, env.org.id).await;
    let read: IdentityLog =
        open_or_refusal(&bob.call(&through(&alice_id, space, org)).await).unwrap();
    assert_eq!(read, own);
    read.entries[0].receipt.verify(&a_key).unwrap();

    pair.a
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(alice_id.principal),
            kt_entry_of(alice_id.principal, &alice_id.credential, &[]),
        )
        .await;
    let retained: IdentityLog =
        open_or_refusal(&bob.call(&through(&alice_id, space, org)).await).unwrap();
    assert_eq!(
        retained, own,
        "removing every consenting key does not revoke the space's admission"
    );
    pair.a.stop().await;
    pair.a_site.stores.primary = Stores::named(&env, "consent-backup").await.primary;
    pair.a = pair
        .a_site
        .start(
            &env,
            vec![pair.b_site.as_peer(&pair.ca)],
            Pair::options(&env, &pair.b_org),
        )
        .await;
    wait_peered(&pair.a, pair.b_site.id()).await;
    wait_peered(&pair.b, pair.a_site.id()).await;
    let read: IdentityLog =
        open_or_refusal(&bob.call(&through(&alice_id, space, org)).await).unwrap();
    assert_eq!(read, own);
    bob.close().await;
    pair.stop().await;
}

/// PRD §4.3, §18.2: forged inputs sent raw cannot complete admission. The actual
/// inviter, addressed KeyPackage, live consent and named sequencer are checked before writes.
async fn admission_boundaries(env: Env) {
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    journaled(&env, &mut alice, &alice_id).await;
    alice.close().await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut bob).await;
    for variant in 0..6 {
        let mut forged = permitted_commit(&bob_id, &alice_id, space, 0, pair.b_site.id());
        let mut consent = forged.consents[0].statement.clone();
        let mut permission = forged.permissions[0].statement.clone();
        let expected = match variant {
            0 => {
                consent.expiry = now();
                Outcome::NotAdmitted
            }
            1 => {
                consent.inviter_principal = alice_id.principal;
                Outcome::NotAdmitted
            }
            2 => {
                consent.key_package_ref = rtk_proto::KeyPackageRef([13; 32]);
                Outcome::NotAdmitted
            }
            3 => {
                permission.sequencer = pair.a_site.id();
                Outcome::NotFound
            }
            4 => {
                permission.principal = bob_id.principal;
                Outcome::NotAdmitted
            }
            _ => {
                permission.expires = now();
                Outcome::NotFound
            }
        };
        forged.consents[0] = Signed::sign(consent, &alice_id.key).unwrap();
        permission.consent = Some(forged.consents[0].clone());
        forged.permissions[0] = Signed::sign(permission, &alice_id.key).unwrap();
        if variant < 3 {
            forged.permissions.clear();
        }
        assert_eq!(
            refused(&bob.call(&forged).await),
            expected,
            "forged variant {variant}"
        );
        assert_eq!(
            refused(&bob.call(&through(&alice_id, space, Some(env.org.id))).await),
            Outcome::NotFound,
            "no admission or entitlement was installed"
        );
    }
    open_or_refusal::<SendAccepted>(
        &bob.call(&permitted_commit(
            &bob_id,
            &alice_id,
            space,
            0,
            pair.b_site.id(),
        ))
        .await,
    )
    .unwrap();
    assert!(
        !open_or_refusal::<IdentityLog>(
            &bob.call(&through(&alice_id, space, Some(env.org.id))).await
        )
        .unwrap()
        .entries
        .is_empty()
    );
    bob.close().await;
    pair.stop().await;
}

/// PRD §4.3, §4.6, §18.2: dropping the captured audience-bound permission and using
/// old wire fields cannot give a new local roster entry journal authority by default.
async fn local_captured_invitation(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let inviter_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    let mut inviter = Client::connect(broker.addr, &env.ca, &inviter_id).await;
    let space = create_space(&mut inviter).await;
    let foreign =
        BrokerId::from_key(&SigningKey::generate(&mut OsRng, KeyClass::Broker).verifying_key());
    let mut captured = permitted_commit(&inviter_id, &alice_id, space, 0, foreign);
    captured.permissions.clear();
    open_or_refusal::<SendAccepted>(&inviter.call(&captured).await).unwrap();
    assert_eq!(
        refused(
            &inviter
                .call(&through(&alice_id, space, Some(env.org.id)))
                .await
        ),
        Outcome::NotFound,
        "a new local admission from captured invitation metadata is not an entitlement"
    );
    // Alice herself explicitly upgrades the admitted leaf for this sequencer.
    upgrade_journal(&mut alice, &alice_id, space, broker.id).await;
    assert_eq!(
        open_or_refusal::<IdentityLog>(
            &inviter
                .call(&through(&alice_id, space, Some(env.org.id)))
                .await
        ),
        Ok(own)
    );
    alice.close().await;
    inviter.close().await;
    broker.stop().await;
}

/// PRD §4.6, §18.2: an admitted but unproved leaf cannot retain an old leaf's journal
/// entitlement when that old leaf leaves. Its own home authentication is required.
async fn local_unproved_leaf(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let inviter_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    alice.close().await;
    let mut inviter = Client::connect(broker.addr, &env.ca, &inviter_id).await;
    let space = create_space(&mut inviter).await;
    open_or_refusal::<SendAccepted>(
        &inviter
            .call(&permitted_commit(
                &inviter_id,
                &alice_id,
                space,
                0,
                broker.id,
            ))
            .await,
    )
    .unwrap();
    assert_eq!(
        open_or_refusal::<IdentityLog>(
            &inviter
                .call(&through(&alice_id, space, Some(env.org.id)))
                .await
        ),
        Ok(own)
    );
    let unlisted = env.org.device_of(alice_id.principal);
    add_members(&mut inviter, space, 1, &[&unlisted]).await;
    open_or_refusal::<SendAccepted>(
        &inviter
            .call(&commit(
                &inviter_id,
                space,
                2,
                Generation(1),
                &[],
                &[alice_id.device],
            ))
            .await,
    )
    .unwrap();
    assert_eq!(
        refused(
            &inviter
                .call(&through(&alice_id, space, Some(env.org.id)))
                .await
        ),
        Outcome::NotFound,
        "the unlisted leaf cannot inherit the removed leaf's home validation"
    );
    inviter.close().await;
    broker.stop().await;
}

/// PRD §4.5, §4.6: the first journal read after a normal rotation uses the immutable
/// original admission, not the signature checked against the replacement certificate.
async fn journal_access_after_rotation(env: Env) {
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut bob).await;
    open_or_refusal::<SendAccepted>(
        &bob.call(&permitted_commit(
            &bob_id,
            &alice_id,
            space,
            0,
            pair.b_site.id(),
        ))
        .await,
    )
    .unwrap();
    let next = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let certificate = Signed::sign(
        rtk_proto::DeviceCertificate {
            device_key: next.verifying_key(),
            admitted_by: rtk_proto::Admitter::Device(alice_id.device),
            ..alice_id.certificate.statement.clone()
        },
        &next,
    )
    .unwrap();
    let mut rotated = commit(&alice_id, space, 1, Generation(1), &[], &[]);
    rotated.rotation = Some(Box::new(rtk_broker::wire::KeyRotation {
        rotation: rtk_identity::DeviceKeyRotation::sign(
            alice_id.principal,
            alice_id.device,
            &alice_id.key,
            &next,
            now(),
        )
        .unwrap(),
        certificate: certificate.clone(),
    }));
    open_or_refusal::<SendAccepted>(&alice.call(&rotated).await).unwrap();
    pair.a
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(alice_id.principal),
            kt_entry_of(alice_id.principal, &alice_id.credential, &[&certificate]),
        )
        .await;
    alice.close().await;
    let read = open_or_refusal::<IdentityLog>(
        &bob.call(&through(&alice_id, space, Some(env.org.id))).await,
    );
    bob.close().await;
    pair.stop().await;
    assert_eq!(read, Ok(own));
}

/// PRD §4.3, §4.6: consent expiry bounds admission, not an already admitted member's
/// entitlement. Sequencer time advances after acceptance, with no target device connected.
async fn journal_access_after_consent_expiry(env: Env) {
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", b_org.id, "b.example").await;
    // Peer checkpoints use their issuance time. Create both before freezing the broker
    // clock so a second boundary during startup cannot make either note come from the future.
    let a_peer = a_site.as_peer(&ca);
    let b_peer = b_site.as_peer(&ca);
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = || Start {
        trust: Some(vec![env.org.anchor.clone(), b_org.anchor.clone()]),
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let a = a_site.start(&env, vec![b_peer], options()).await;
    let b = b_site.start(&env, vec![a_peer], options()).await;
    wait_peered(&a, b_site.id()).await;
    wait_peered(&b, a_site.id()).await;
    let alice_id = env.org.identity();
    let bob_id = b_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    alice.close().await;
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut bob).await;
    let mut admission = permitted_commit(&bob_id, &alice_id, space, 0, b_site.id());
    admission.consents[0].statement.expiry =
        rtk_env::Clock::now(&*clock).saturating_add(rtk_types::DurationMs::from_mins(1));
    admission.consents[0] =
        Signed::sign(admission.consents[0].statement.clone(), &alice_id.key).unwrap();
    admission.permissions[0].statement.expires = admission.consents[0].statement.expiry;
    admission.permissions[0].statement.consent = Some(admission.consents[0].clone());
    admission.permissions[0] =
        Signed::sign(admission.permissions[0].statement.clone(), &alice_id.key).unwrap();
    open_or_refusal::<SendAccepted>(&bob.call(&admission).await).unwrap();
    clock.advance(rtk_types::DurationMs::from_mins(2));
    let read = open_or_refusal::<IdentityLog>(
        &bob.call(&through(&alice_id, space, Some(env.org.id))).await,
    );
    bob.close().await;
    a.stop().await;
    b.stop().await;
    assert_eq!(read, Ok(own));
}

/// PRD §18.2, §18.7: F captures a real B admission receipt and every earlier artifact.
/// Only B is its audience; F cannot serve its own invented reader with any captured proof.
async fn captured_admission(env: Env) {
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let f_org = Org::new(false);
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", b_org.id, "b.example").await;
    let mut f_site = Site::other(&env, &ca, "f.peers.test", f_org.id, "f.example").await;
    let signing = FakePeer::key_below(a_site.id());
    f_site.key = signing.verifying_key();
    let options = || Start {
        trust: Some(vec![
            env.org.anchor.clone(),
            b_org.anchor.clone(),
            f_org.anchor.clone(),
        ]),
        ..Start::default()
    };
    let a = a_site
        .start(
            &env,
            vec![b_site.as_peer(&ca), f_site.as_peer(&ca)],
            options(),
        )
        .await;
    let b = b_site
        .start(&env, vec![a_site.as_peer(&ca)], options())
        .await;
    wait_peered(&a, b_site.id()).await;
    wait_peered(&b, a_site.id()).await;
    let mut fake = FakePeer::connect(&a_site, &ca, &f_site.cert, signing.clone(), None).await;
    wait_peered(&a, f_site.id()).await;
    let alice_id = env.org.identity();
    let bob_id = b_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let own = journaled(&env, &mut alice, &alice_id).await;
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut bob).await;
    let commit = permitted_commit(&bob_id, &alice_id, space, 0, b_site.id());
    open_or_refusal::<SendAccepted>(&bob.call(&commit).await).unwrap();
    let receipt = upgrade_journal(&mut alice, &alice_id, space, b_site.id()).await;
    alice.close().await;
    assert_eq!(
        open_or_refusal::<IdentityLog>(
            &bob.call(&through(&alice_id, space, Some(env.org.id))).await
        ),
        Ok(own)
    );
    // F can re-sign a captured receipt with its own key; the home-signed audience remains B.
    for (id, admissions) in [
        (801, vec![]),
        (802, vec![receipt.clone()]),
        (
            803,
            vec![Signed::sign(receipt.statement.clone(), &signing).unwrap()],
        ),
    ] {
        fake.send(&PeerMessage::AdmittedJournalRead {
            id,
            principal: alice_id.principal,
            after: 0,
            space,
            reader: f_org.identity().principal,
            admissions,
        })
        .await;
        loop {
            if let PeerMessage::Journal {
                id: answered,
                page,
                refused,
            } = fake.recv(WAIT).await.unwrap()
                && answered == id
            {
                assert!(page.is_none());
                assert_eq!(refused, Some(Outcome::NotFound));
                break;
            }
        }
    }
    fake.send(&PeerMessage::ValidateAdmission {
        id: 804,
        certificate: Box::new(alice_id.certificate.clone()),
        permission: Box::new(commit.permissions[0].clone()),
    })
    .await;
    loop {
        if let PeerMessage::AdmissionValidated {
            id: 804,
            validation,
        } = fake.recv(WAIT).await.unwrap()
        {
            assert!(
                validation.is_none(),
                "captured permission has the wrong peer audience"
            );
            break;
        }
    }
    // Home validation authenticates only the current KT device and the exact audience.
    // An unconsummated valid permission gets historical validation but no journal read.
    let base = rtk_broker::identity_admission::JournalPermission {
        home: None,
        principal: alice_id.principal,
        org: env.org.id,
        device: alice_id.device,
        space,
        sequencer: fake.id,
        expires: now().saturating_add(rtk_types::DurationMs::from_hours(1)),
        consent: Some(commit.consents[0].clone()),
    };
    let unlisted = env.org.device_of(alice_id.principal);
    for variant in 0..6 {
        let mut permission = base.clone();
        let mut certificate = alice_id.certificate.clone();
        let mut signer = &alice_id.key;
        match variant {
            0 => {
                certificate = unlisted.certificate.clone();
                signer = &unlisted.key;
                permission.device = unlisted.device;
                permission.consent = Some(
                    Signed::sign(commit.consents[0].statement.clone(), &unlisted.key).unwrap(),
                );
            }
            1 => {
                signer = &bob_id.key;
            }
            2 => {
                permission.principal = bob_id.principal;
            }
            3 => {
                permission.expires = now();
            }
            4 => {
                permission.org = bob_id.credential.statement.org;
            }
            _ => {
                permission.consent.as_mut().unwrap().statement.space =
                    SpaceId::from_bytes(random16());
            }
        }
        let id = 805 + variant;
        fake.send(&PeerMessage::ValidateAdmission {
            id,
            certificate: Box::new(certificate),
            permission: Box::new(Signed::sign(permission, signer).unwrap()),
        })
        .await;
        loop {
            if let PeerMessage::AdmissionValidated {
                id: answered,
                validation,
            } = fake.recv(WAIT).await.unwrap()
                && answered == id
            {
                assert!(
                    validation.is_none(),
                    "invalid home-validation variant {variant}"
                );
                break;
            }
        }
    }
    fake.send(&PeerMessage::ValidateAdmission {
        id: 811,
        certificate: Box::new(alice_id.certificate.clone()),
        permission: Box::new(Signed::sign(base, &alice_id.key).unwrap()),
    })
    .await;
    loop {
        if let PeerMessage::AdmissionValidated {
            id: 811,
            validation,
        } = fake.recv(WAIT).await.unwrap()
        {
            validation
                .expect("positive home-validation control")
                .verify(&a.key)
                .unwrap();
            break;
        }
    }
    bob.close().await;
    a.stop().await;
    b.stop().await;
}

/// `bob@b.example` asked of A resolves through B's KT (FED-18.1-HANDLE-RESOLVE): the answer
/// verifies under B's KT keys. A prefix, a near miss, the same name at another domain and an
/// unknown name all get A's uniform not-found, byte for byte.
async fn handle_resolution(env: Env) {
    let pair = Pair::new(&env).await;
    let bob = pair.b_org.identity();
    let mut entry = kt_entry(&bob);
    entry
        .attributes
        .push(rtk_kt::KtAttribute::Handle(rtk_kt::HandleBinding {
            handle: "bob@b.example".into(),
            principal: bob.principal,
            status: rtk_kt::HandleStatus::Active,
            kt_position: 0,
            forward_until: None,
        }));
    pair.b
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Handle("bob@b.example".into()),
            entry,
        )
        .await;
    let https = Https::new(pair.a.addr, &env.ca);
    let lookup = |identifier: rtk_kt::LookupIdentifier| {
        let https = &https;
        async move {
            https
                .request(
                    "POST",
                    "/v1/kt/lookup",
                    rtk_codec::to_vec(&identifier).unwrap(),
                    &[],
                )
                .await
        }
    };
    let found = lookup(rtk_kt::LookupIdentifier::Handle("bob@b.example".into())).await;
    assert_eq!(found.status, 200);
    let response: rtk_kt::LookupResponse = rtk_codec::from_slice(&found.body).unwrap();
    let verified = rtk_kt::verify_lookup(&response, pair.b.kt_vrf).unwrap();
    assert_eq!(verified.principal, bob.principal);

    let baseline = lookup(rtk_kt::LookupIdentifier::Principal(
        rtk_types::PrincipalId::from_bytes(random16()),
    ))
    .await;
    assert_eq!(baseline.status, 404);
    for handle in [
        "bob@b.exampl",
        "bo@b.example",
        "bob@c.example",
        "nobody@b.example",
        "bob@a.example",
    ] {
        let reply = lookup(rtk_kt::LookupIdentifier::Handle(handle.into())).await;
        assert_eq!(reply.status, 404, "{handle}");
        assert_eq!(reply.body, baseline.body, "{handle}");
        assert_eq!(
            reply.headers.get("content-type"),
            baseline.headers.get("content-type"),
            "{handle}"
        );
    }
    pair.stop().await;
}

/// Bob's laptop revokes his phone at B, its home (FED-18.6-REVOCATION-PRIORITY): the phone's
/// session ends, and A, which sequences their shared space, commits the revocation to its own
/// authority journal within seconds, far inside the revocation staleness bound. While A is
/// down, a revocation of Bob's tablet waits at B; when the link comes back B sends it again and
/// A commits it.
async fn revocation_propagation(env: Env) {
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let laptop_id = pair.b_org.identity();
    let phone_id = pair.b_org.device_of(laptop_id.principal);
    let tablet_id = pair.b_org.device_of(laptop_id.principal);
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut laptop = Client::connect(pair.b.addr, &env.ca, &laptop_id).await;
    let mut phone = Client::connect(pair.b.addr, &env.ca, &phone_id).await;
    let (_space, _) = space_with(&mut alice, &mut [&mut laptop, &mut phone]).await;

    let started = tokio::time::Instant::now();
    let ack: AuthorityAck =
        open_or_refusal(&laptop.call(&revoke_device(&laptop_id, &phone_id)).await).unwrap();
    assert!(!ack.deduplicated);
    assert_eq!(phone.ended(WAIT).await, Some(Some(Outcome::PolicyDenied)));
    await_events(&env, &pair.a_site.stores, &laptop_id, 1).await;
    let remote = pair.a.running.authority();
    let target = RevocationTarget::Device {
        principal: laptop_id.principal,
        device: phone_id.device,
    };
    while !remote.revoked(target.clone()).await.unwrap() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "peer did not apply the removal"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(5)
            && took.as_millis()
                < u128::from(rtk_types::defaults::REVOCATION_FEED_FRESHNESS.as_millis()),
        "in effect at the peer within the bound ({took:?})"
    );

    // A partition: A stops; Bob's devices that used it lose their sessions and come back.
    let Pair {
        ca,
        a_site,
        b_site,
        b_org,
        a,
        b,
    } = pair;
    alice.close().await;
    a.stop().await;
    assert_eq!(
        laptop.ended(WAIT).await,
        Some(Some(Outcome::TargetUnavailable)),
        "a session whose requests a lost peer served ends; it resumes from its cursors"
    );
    let mut laptop = Client::connect(b.addr, &env.ca, &laptop_id).await;
    let ack: AuthorityAck =
        open_or_refusal(&laptop.call(&revoke_device(&laptop_id, &tablet_id)).await).unwrap();
    assert!(!ack.deduplicated);
    assert_eq!(principal_events(&env, &a_site.stores, &laptop_id).await, 1);

    // The operator's saved pin is days old. Reconnect from that pin,
    // with a fresh witnessed head available only at B's configured source.
    let mut pin = b_site.as_peer(&ca);
    let log = pin.kt.get_mut(&b_org.id).unwrap();
    let current = log.checkpoint.clone();
    let then = rtk_types::Timestamp::from_millis(
        now().as_millis() - rtk_types::DurationMs::from_days(3).as_millis(),
    );
    log.checkpoint = refresh_peer_note(&current, then);
    log.source = Some(served_log(&env, current).await);
    let a = a_site
        .start(&env, vec![pin], Pair::options(&env, &b_org))
        .await;
    wait_peered(&a, b_site.id()).await;
    await_events(&env, &a_site.stores, &laptop_id, 2).await;
    // Both the live decision and the one learned by replay keep their original scope.
    let authority = a.running.authority();
    for (device, revoked) in [(&phone_id, true), (&tablet_id, true), (&laptop_id, false)] {
        assert_eq!(
            authority
                .revoked(RevocationTarget::Device {
                    principal: laptop_id.principal,
                    device: device.device,
                })
                .await
                .unwrap(),
            revoked
        );
    }
    assert!(
        !authority
            .revoked(RevocationTarget::Principal(laptop_id.principal))
            .await
            .unwrap()
    );
    assert_eq!(
        Client::establish(b.addr, &env.ca, &tablet_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied)
    );
    laptop.close().await;
    a.stop().await;
    b.stop().await;
}

/// A link saturated with ordinary traffic still carries a revocation first
/// (FED-18.6-REVOCATION-PRIORITY): a scripted peer stops reading while A sends it a member's
/// deliveries form a known backlog on the link; a revocation committed then reaches the
/// peer ahead of everything queued (behind only what was already on the wire), and the queued
/// deliveries follow it.
async fn revocation_priority(env: Env) {
    let f_org = Org::new(false);
    let mut options = Start::default();
    // One delivery decision per pump iteration makes the persisted decision for message N
    // a barrier: each of its N - 1 predecessors has already been handed to the link.
    options.limits.catch_up_page = 1;
    let (_a_site, a, mut fake) = with_fake_peer_options(&env, &f_org, Some(4_096), options).await;
    let alice_id = env.org.identity();
    let dave = f_org.identity();
    let erin_id = env.org.identity();
    let erin_spare = env.org.device_of(erin_id.principal);
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let space = create_space(&mut alice).await;
    let added = add_members(&mut alice, space, 0, &[&dave]).await;
    const FLOOD: usize = 320;
    // Keep this barrier at federation::LANE. The decision for message 255 proves that its
    // 255 predecessors were handed to the link. Requiring fewer than 128 deliveries before
    // the revocation below proves that some of those predecessors remained queued; others
    // may already have reached the wire. A smaller lane may block the pump before this barrier.
    const QUEUED_THROUGH: usize = 256;
    let body = vec![0x5a; 64 * 1024];
    let mut expected = Vec::new();
    for _ in 0..FLOOD {
        let accepted = send_text(&mut alice, space, 1, &body).await;
        expected.push(accepted.annotation.statement.message_ref());
        // This peer remains live during setup; it stops reading only after subscription.
        fake.send(&PeerMessage::Ping).await;
    }
    let home = SessionId::from_bytes(random16());
    let resume = Frame::wrap(
        7,
        &SessionResume {
            cursors: vec![Cursor {
                space,
                after: Seq(added),
            }],
        },
    )
    .unwrap();
    fake.send(&forwarded(1, route(fake.id, 1), space, home, &dave, resume))
        .await;
    let mut initial = Vec::new();
    let frames = response_keeping(&mut fake, 1, &mut initial).await;
    assert!(
        frames[0].open::<Accepted>().is_ok(),
        "Dave's subscription runs at A"
    );

    // The first delivery proves that catch-up finished its notices pass. With one-item pages,
    // the remaining 319 pages may each wait on the 25 ms delivery-retry timer: about eight
    // seconds of real time against WAIT (30 s) and the peer-silence limit (40 s).
    // Then stop reading and freeze time while the remaining catch-up saturates TLS.
    if initial.is_empty() {
        initial.push(fake.recv(WAIT).await.expect("the first catch-up delivery"));
    }
    let mut received: Vec<_> = initial
        .iter()
        .map(|message| {
            let PeerMessage::Deliver { frame, .. } = message else {
                panic!("expected a catch-up delivery, got {message:?}");
            };
            Item::from_frame(frame)
                .expect("message frame")
                .annotation()
                .statement
                .message_ref()
        })
        .collect();

    // Connect only after the durable setup so Erin cannot hit the 120 s idle timeout.
    let mut erin = Client::connect(a.addr, &env.ca, &erin_id).await;
    // Slow database I/O must not turn this ordering probe into the separate write-deadline
    // test. The 300 s deadlock watchdog needs commit latency below roughly 0.4 s for the
    // remaining catch-up decisions; it is not a performance assertion.
    rtk_testkit::with_paused_time(async {
        // Sender acknowledgments alone do not prove that the asynchronous delivery pump ran.
        // Its durable decision for this message proves that all 255 earlier flood messages
        // were handed to the link before the revocation is submitted.
        let barrier = expected[QUEUED_THROUGH - 1];
        while a.running.delivery_outcome(barrier, dave.device).await
            != Some(rtk_retention::copy::CopyState::Delivered)
        {
            tokio::task::yield_now().await;
        }
        // The TLS writer is still blocked. Fill the entire 256-place
        // end lane before submitting a revocation on the same peer link.
        // A shared priority queue would now reset that link.
        let mut handles = BTreeSet::new();
        for _ in 0..260 {
            let handle = rtk_types::SecretHandleId::from_bytes(random16());
            handles.insert(handle);
            let end = RevokeSubmit {
                id: RevocationId::from_bytes(random16()),
                target: RevocationTarget::Secret { space, handle },
                compromised_since: None,
                requested_at: now(),
            };
            let committed: SecretRevocationAck = open_or_refusal(&alice.call(&end).await).unwrap();
            assert!(matches!(committed, SecretRevocationAck::Committed { .. }));
        }
        let ack: AuthorityAck =
            open_or_refusal(&erin.call(&revoke_device(&erin_id, &erin_spare)).await).unwrap();
        assert!(!ack.deduplicated);
        assert!(a.running.peered(fake.id));
        let mut passed = None;

        // Count every flood message on each side of the revocation.
        let mut before = received.len();
        let mut after = 0usize;
        let mut revocation = None;
        while revocation.is_none() || passed.is_none() || before + after < FLOOD {
            match fake.recv(WAIT).await {
                Some(PeerMessage::Deliver { frame, .. }) => {
                    if let Ok(notice) = frame.open::<rtk_broker::wire::NoticeDeliver>()
                        && let rtk_broker::wire::Notice::SecretRevoked(end) = notice.notice
                    {
                        assert_eq!(
                            (end.space, end.issuer, end.through),
                            (space, alice_id.principal, None)
                        );
                        assert!(handles.contains(&end.handle));
                        assert!(revocation.is_some(), "the authority lane drains first");
                        passed.get_or_insert(received.len());
                    }
                    if let Some(Item::Message(message)) = Item::from_frame(&frame) {
                        received.push(message.annotation.statement.message_ref());
                        if revocation.is_none() {
                            before += 1;
                        } else {
                            after += 1;
                        }
                    }
                }
                Some(PeerMessage::Authority {
                    credential, event, ..
                }) => revocation = Some((credential, event)),
                Some(_) => {}
                None => panic!(
                    "the link went quiet: {before} before, {after} after, revocation {}",
                    revocation.is_some()
                ),
            }
        }
        assert_eq!(
            received, expected,
            "every queued delivery arrives once and in order"
        );
        assert!(
            passed.unwrap() < 128,
            "the secret end also passes queued messages"
        );
        let (credential, event) = revocation.unwrap();
        assert_eq!(
            *credential, erin_id.credential,
            "it names the principal's org"
        );
        assert!(matches!(
            *event,
            AuthorityEvent::Revocation {
                target: RevocationTarget::Device { device, .. },
                ..
            } if device == erin_spare.device
        ));
        assert!(
            before < 128,
            "the revocation passed the queued deliveries ({before} before it, {after} after)"
        );
    })
    .await;
    alice.close().await;
    erin.close().await;
    a.stop().await;
}

/// From its confirmation on, a revocation goes ahead of whatever waits for the link, also while the
/// broker has yet to read it from its index (FED-18.6-REVOCATION-PRIORITY): the link is full, the read is
/// held, and what the peer then takes off the wire ends without the end of a secret, the last deliveries or
/// the copy of a journal that the peer asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_revocation_that_is_not_queued_yet_holds_the_other_traffic_back() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let f_org = Org::new(false);
    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let settings = rtk_broker::federation::FederationSettings {
        listen: site.address(),
        identity: site.cert.identity(),
        peers: vec![Peer {
            key: key.verifying_key(),
            name: "f.peers.test".into(),
            address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
            roots: vec![ca.root()],
            orgs: [f_org.id].into(),
            kt: peer_kt([f_org.id]),
            handle_domains: BTreeSet::new(),
        }],
    };
    // With kept heads the broker offers its partner a copy of its journals.
    let kept = tempfile::tempdir().unwrap();
    let heads = kept.path().join("heads.rce");
    let pinned = witnessed(&[], &log_key(7));
    let mut options = Start {
        trust: Some(vec![env.org.anchor.clone(), f_org.anchor.clone()]),
        witnessing: Some(rtk_broker::witnessing::JournalWitnessing {
            policy: pinned.policy,
            origin: pinned.origin,
            retained_heads: heads.clone(),
            network: rtk_broker::witnessing::WitnessNetwork {
                ca: Vec::new(),
                internal_destinations: Vec::new(),
            },
        }),
        ..Start::default()
    };
    // The decision about one message shows that those before it were handed to the link.
    options.limits.catch_up_page = 1;
    let (a, primary, authority) = counting::start_with(&env, options, Some(settings)).await;
    let (alice_id, erin_id) = (env.org.identity(), env.org.identity());
    let erin_spare = env.org.device_of(erin_id.principal);
    let dave = f_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let space = create_space(&mut alice).await;
    let head = rtk_store::JournalStore::head(&authority, Scope::Space(space))
        .await
        .unwrap();
    assert!(head.position > 0, "the space has a journal to copy");
    let offer = witnessed(&[head], &log_key(7));
    std::fs::write(&heads, rtk_codec::to_vec(&offer).unwrap()).unwrap();
    let mut fake = FakePeer::connect(&site, &ca, &cert, key, Some(4_096)).await;
    wait_peered(&a, fake.id).await;
    while !matches!(
        fake.recv(WAIT).await.expect("the offer of the copy"),
        PeerMessage::JournalHeads(_)
    ) {}
    let added = add_members(&mut alice, space, 0, &[&dave]).await;
    // More than the buffers of the connection take, and less than the lane does.
    const FLOOD: usize = 200;
    let body = vec![0x5a; 64 * 1024];
    let mut last = None;
    for _ in 0..FLOOD {
        let accepted = send_text(&mut alice, space, 1, &body).await;
        last = Some(accepted.annotation.statement.message_ref());
        fake.send(&PeerMessage::Ping).await;
    }
    let mut erin = Client::connect(a.addr, &env.ca, &erin_id).await;
    let home = SessionId::from_bytes(random16());
    let resume = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(added),
        }],
    };
    let resume = Frame::wrap(7, &resume).unwrap();
    fake.send(&forwarded(1, route(fake.id, 1), space, home, &dave, resume))
        .await;
    let mut early = Vec::new();
    let frames = response_keeping(&mut fake, 1, &mut early).await;
    assert!(frames[0].open::<Accepted>().is_ok());
    let last = last.unwrap();
    tokio::time::timeout(WAIT, async {
        while a.running.delivery_outcome(last, dave.device).await
            != Some(rtk_retention::copy::CopyState::Delivered)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("everything is handed to the link");

    let held = primary.hold_revocations().await;
    let handle = rtk_types::SecretHandleId::from_bytes(random16());
    let end = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Secret { space, handle },
        compromised_since: None,
        requested_at: now(),
    };
    let revoked: AuthorityAck =
        open_or_refusal(&erin.call(&revoke_device(&erin_id, &erin_spare)).await).unwrap();
    assert!(!revoked.deduplicated);

    let request_id = 1u64;
    let next = PeerMessage::JournalNext {
        request_id,
        evidence: false,
        after: rtk_proto::JournalHead::genesis(head.scope),
    };
    fake.send(&next).await;

    // The peer reads again, and takes what was on the wire before the confirmation.
    let is_end = |frame: &Frame| {
        frame
            .open::<rtk_broker::wire::NoticeDeliver>()
            .is_ok_and(|notice| {
                matches!(notice.notice, rtk_broker::wire::Notice::SecretRevoked(end) if end.handle == handle)
            })
    };
    let mut taken = early.len();
    loop {
        match fake.recv(Duration::from_secs(1)).await {
            Some(PeerMessage::Deliver { frame, .. }) => {
                assert!(!is_end(&frame), "the end of a secret passed the revocation");
                taken += 1;
            }
            Some(PeerMessage::JournalPart { .. }) => panic!("a copy passed the revocation"),
            Some(PeerMessage::Authority { .. }) => panic!("the read of the index is held"),
            Some(_) => {}
            None => break,
        }
    }
    assert!(taken < FLOOD, "every delivery passed the revocation");
    // A delivery (or a mirror part) is already waiting. A later secret end
    // must still precede both when the index opens.
    let ended: SecretRevocationAck = open_or_refusal(&alice.call(&end).await).unwrap();
    assert!(matches!(ended, SecretRevocationAck::Committed { .. }));
    assert!(fake.recv(QUIET).await.is_none());
    drop(held);
    let mut revocation = false;
    let mut secret = false;
    let mut copy = false;
    while !revocation || !secret || !copy || taken < FLOOD {
        match fake.recv(WAIT).await {
            Some(PeerMessage::Authority { event, .. }) => {
                assert!(matches!(
                    *event,
                    AuthorityEvent::Revocation {
                        target: RevocationTarget::Device { device, .. },
                        ..
                    } if device == erin_spare.device
                ));
                revocation = true;
            }
            Some(PeerMessage::Deliver { frame, .. }) => {
                assert!(revocation, "the revocation goes first");
                if is_end(&frame) {
                    secret = true;
                } else {
                    assert!(secret, "an ordinary delivery passed the waiting secret end");
                    taken += 1;
                }
            }
            Some(PeerMessage::JournalPart {
                checkpoint: false,
                first: true,
                bytes,
                ..
            }) => {
                assert!(revocation, "the revocation goes first");
                assert!(bytes.starts_with(&request_id.to_be_bytes()) && bytes.len() > 8);
                assert!(secret, "a journal copy passed the waiting secret end");
                assert!(taken >= FLOOD, "a journal copy passed queued deliveries");
                copy = true;
            }
            Some(_) => {}
            None => {
                panic!("quiet: {taken} deliveries, end of the secret {secret}, copy {copy}")
            }
        }
    }
    assert!(a.running.peered(fake.id), "the link stayed up");
    alice.close().await;
    erin.close().await;
    a.stop().await;
}

/// Route headers and message IDs (FED-18.7-ROUTING), against a scripted peer F. As Dave's home
/// broker F forwards his message, and A sequences it; the same message ID again, even carrying
/// another frame, gets the first answer and sequences nothing; a route already through A (a
/// loop), one with no hops left, one not ending at its sender and an over-long one are dropped.
/// As a sequencer F is asked to locate a space, gets Alice's forwarded request with A's route,
/// and delivers to her: each message ID once, never along a looping or spent route, and only to
/// a device whose session forwarded to F; when F ends her proxied pairing, her session ends.
async fn routing(env: Env) {
    let f_org = Org::new(false);
    let (a_site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let alice_id = env.org.identity();
    let erin_id = env.org.identity();
    let dave = f_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut erin = Client::connect(a.addr, &env.ca, &erin_id).await;
    let space = create_space(&mut alice).await;
    let added = add_members(&mut alice, space, 0, &[&dave]).await;
    resume(&mut alice, space, 0).await;
    items_through(&mut alice, added, WAIT).await;

    let home = SessionId::from_bytes(random16());
    let send = |corr: u64, body: &[u8]| {
        Frame::wrap(corr, &message(&dave, space, 1, &Spec::text(), body)).unwrap()
    };
    fake.send(&forwarded(
        1,
        route(fake.id, 1),
        space,
        home,
        &dave,
        send(11, b"once"),
    ))
    .await;
    let first = response(&mut fake, 1).await;
    let accepted: SendAccepted = open_or_refusal(&first[0]).unwrap();
    accepted.annotation.verify(&a.key).unwrap();
    fake.send(&forwarded(
        2,
        route(fake.id, 1),
        space,
        home,
        &dave,
        send(12, b"twice"),
    ))
    .await;
    assert_eq!(
        response(&mut fake, 2).await,
        first,
        "a duplicate gets the first answer"
    );

    let a_id = a_site.id();
    let stranger =
        BrokerId::from_key(&SigningKey::generate(&mut OsRng, KeyClass::Broker).verifying_key());
    let bad_routes = [
        (
            3,
            Route {
                message: [3; 32],
                path: vec![a_id, fake.id],
                hops_left: MAX_HOPS,
            },
        ),
        (
            4,
            Route {
                message: [4; 32],
                path: vec![fake.id],
                hops_left: 0,
            },
        ),
        (
            5,
            Route {
                message: [5; 32],
                path: vec![stranger],
                hops_left: MAX_HOPS,
            },
        ),
        (
            6,
            Route {
                message: [6; 32],
                path: [vec![stranger; 8], vec![fake.id]].concat(),
                hops_left: MAX_HOPS,
            },
        ),
    ];
    for (id, route) in bad_routes {
        fake.send(&forwarded(
            id,
            route,
            space,
            home,
            &dave,
            send(20 + id, b"looped"),
        ))
        .await;
    }
    unanswered(&mut fake, &[3, 4, 5, 6], QUIET).await;
    let seen = items(&mut alice, 3, QUIET).await;
    assert_eq!(seen.len(), 1, "one message sequenced: {seen:?}");
    assert_eq!(seen[0].seq(), accepted.annotation.statement.seq.0);
    assert_eq!(seen[0].body().unwrap(), b"once");

    // F as the sequencer of a space A does not have.
    let remote = SpaceId::from_bytes(random16());
    let remote_resume = SessionResume {
        cursors: vec![Cursor {
            space: remote,
            after: Seq(0),
        }],
    };
    let (reply, alice_home) = tokio::join!(alice.call(&remote_resume), async {
        let mut located = false;
        loop {
            match fake.recv(WAIT).await.expect("A asks F") {
                PeerMessage::Locate { id, space, path } => {
                    assert_eq!(space, remote);
                    assert_eq!(path, vec![a_id], "asked by A");
                    fake.send(&PeerMessage::Located {
                        id,
                        relays: Some(0),
                    })
                    .await;
                    located = true;
                }
                PeerMessage::Request {
                    id,
                    route,
                    space,
                    session,
                    origin,
                    frame,
                } => {
                    assert!(located, "located first");
                    assert_eq!(space, remote);
                    assert_eq!(route.path, vec![a_id], "the route names A");
                    assert_eq!(route.hops_left, MAX_HOPS);
                    assert_eq!(origin.certificate, alice_id.certificate);
                    assert_eq!(origin.credential, alice_id.credential);
                    let accepted = Frame::wrap(
                        frame.corr,
                        &Accepted {
                            seq: None,
                            data: None,
                        },
                    )
                    .unwrap();
                    fake.send(&PeerMessage::Response {
                        id,
                        frames: vec![accepted],
                    })
                    .await;
                    return session;
                }
                _ => {}
            }
        }
    });
    open_or_refusal::<Accepted>(&reply).unwrap();
    assert_eq!(alice_home, alice.session);

    let deliver = |device, message: u8, path: Vec<BrokerId>, hops_left: u8, marker: u64| {
        PeerMessage::Deliver {
            route: Route {
                message: [message; 32],
                path,
                hops_left,
            },
            device,
            frame: Frame::wrap(
                0,
                &Accepted {
                    seq: Some(Seq(marker)),
                    data: None,
                },
            )
            .unwrap(),
        }
    };
    let f = fake.id;
    for message in [
        deliver(
            (alice_id.principal, alice_id.device),
            41,
            vec![f],
            MAX_HOPS,
            1,
        ),
        deliver(
            (alice_id.principal, alice_id.device),
            41,
            vec![f],
            MAX_HOPS,
            1,
        ),
        deliver(
            (alice_id.principal, alice_id.device),
            42,
            vec![a_id, f],
            MAX_HOPS,
            2,
        ),
        deliver((alice_id.principal, alice_id.device), 43, vec![f], 0, 3),
        deliver(
            (erin_id.principal, erin_id.device),
            44,
            vec![f],
            MAX_HOPS,
            4,
        ),
        deliver(
            (alice_id.principal, alice_id.device),
            45,
            vec![f],
            MAX_HOPS,
            5,
        ),
    ] {
        fake.send(&message).await;
    }
    let mut markers = Vec::new();
    while let Some(frame) = alice.next(QUIET).await {
        if let Ok(accepted) = frame.open::<Accepted>() {
            markers.extend(accepted.seq.map(|seq| seq.0));
        }
    }
    assert_eq!(
        markers,
        vec![1, 5],
        "once each, never along a loop or spent route"
    );
    assert!(
        erin.next(QUIET).await.is_none(),
        "nothing for a device that never forwarded to F"
    );

    fake.send(&PeerMessage::Ended {
        device: (alice_id.principal, alice_id.device),
        session: alice_home,
    })
    .await;
    assert_eq!(
        alice.ended(WAIT).await,
        Some(Some(Outcome::TargetUnavailable)),
        "her proxied pairing ended, so her session ends and she resumes from her cursors"
    );
    erin.close().await;
    a.stop().await;
}

/// A home broker reaches the sequencer of a space through a forwarding broker when the two do
/// not peer (FED-18.7-ROUTING, §18.7): Q sequences Alice's space and H homes Bob; only R peers
/// with both, and Q pins R to speak for Bob's org. Bob's requests reach Q through R and Q's
/// deliveries reach Bob through R, each item once and annotated by Q. A revocation of Bob's
/// phone at H reaches Q through R, and Q commits it. When R goes down, Bob's session, which R
/// carried, ends, and he resumes from his cursors.
async fn relayed_space(env: Env) {
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let r_org = Org::new(false);
    let q_site = Site::main(&env, &ca, "q.peers.test", env.org.id, "q.example");
    let r_site = Site::other(&env, &ca, "r.peers.test", r_org.id, "r.example").await;
    let h_site = Site::other(&env, &ca, "h.peers.test", b_org.id, "h.example").await;
    let options = || Start {
        trust: Some(vec![
            env.org.anchor.clone(),
            b_org.anchor.clone(),
            r_org.anchor.clone(),
        ]),
        ..Start::default()
    };
    let mut r_at_q = r_site.as_peer(&ca);
    r_at_q.orgs.insert(b_org.id);
    r_at_q.kt.extend(peer_kt([b_org.id]));
    let q = q_site.start(&env, vec![r_at_q.clone()], options()).await;
    let r = r_site
        .start(
            &env,
            vec![q_site.as_peer(&ca), h_site.as_peer(&ca)],
            options(),
        )
        .await;
    let h = h_site
        .start(&env, vec![r_site.as_peer(&ca)], options())
        .await;
    wait_peered(&q, r_site.id()).await;
    wait_peered(&r, q_site.id()).await;
    wait_peered(&r, h_site.id()).await;
    wait_peered(&h, r_site.id()).await;

    let alice_id = env.org.identity();
    let bob_id = b_org.identity();
    let phone_id = b_org.device_of(bob_id.principal);
    let mut alice = Client::connect(q.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(h.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;

    let mut outsider = Client::connect(h.addr, &env.ca, &b_org.identity()).await;
    private_handoffs(&mut outsider, space).await;
    outsider.close().await;

    let from_alice = send_text(&mut alice, space, 1, b"from alice").await;
    let seq = from_alice.annotation.statement.seq.0;
    let got = items_through(&mut bob, seq, WAIT).await;
    assert_seqs(&got, &q.key, &[seq]);
    assert_eq!(got[0].body().unwrap(), b"from alice");
    let from_bob = send_text(&mut bob, space, 1, b"from bob").await;
    from_bob.annotation.verify(&q.key).expect("sequenced by Q");
    for member in [&mut alice, &mut bob] {
        let operators: rtk_broker::wire::Forwarders = open_or_refusal(
            &member
                .call(&rtk_broker::wire::ForwardersRead { space })
                .await,
        )
        .unwrap();
        assert_eq!(operators.operators.len(), 1);
        let relay = &operators.operators[0];
        assert_eq!(relay.key, r.key);
        relay.statement.verify(&r.key).unwrap();
    }
    let bob_seq = from_bob.annotation.statement.seq.0;
    assert_eq!(bob_seq, seq + 1);
    for client in [&mut alice, &mut bob] {
        let got = items_through(client, bob_seq, WAIT).await;
        let last = got.last().expect("Bob's message arrives");
        assert_eq!(last.seq(), bob_seq);
        assert_eq!(last.body().unwrap(), b"from bob");
        last.annotation().verify(&q.key).unwrap();
    }
    // §7.9. A message whose file list was sealed to a key that Q doesn't have is refused. Sealed again,
    // the same signed message has the same ID, and R passes it on all the same.
    let blob = upload_file(&mut bob, space).await;
    let uses = [rtk_proto::files::FileUse {
        ciphertext_hash: blob,
        end: rtk_proto::files::FileEnd::Message,
    }];
    let opening = rtk_crypto::FileOpening::generate(&mut OsRng);
    let spec = Spec::text();
    let mut with_file = header(&bob_id, space, &spec, b"with a file").statement;
    with_file.file_commitment = Some(rtk_proto::files::commitment(&opening, &uses).unwrap());
    let signed = Signed::sign(with_file, &bob_id.key).unwrap();
    let mut sent = message_with(signed, space, 1, b"with a file");
    let mut key = declare(&mut bob, &mut sent, &opening, &uses, now()).await;
    let resealed = sent.clone();
    key.public = rtk_crypto::X25519Secret::generate(&mut OsRng).public_key();
    sent.file_instruction = Some(
        rtk_proto::files::FileInstruction::seal(
            &key,
            &sent.header,
            &sent.mls,
            &opening,
            &uses,
            now(),
            &bob_id.key,
        )
        .unwrap(),
    );
    assert_eq!(refused(&bob.call(&sent).await), Outcome::PolicyInputStale);
    assert_eq!(sent.header, resealed.header);
    let accepted = open_or_refusal::<SendAccepted>(&bob.call(&resealed).await).unwrap();
    assert!(!accepted.deduplicated);
    accepted.annotation.verify(&q.key).expect("sequenced by Q");
    let file_seq = accepted.annotation.statement.seq.0;
    for client in [&mut alice, &mut bob] {
        let got = items_through(client, file_seq, WAIT).await;
        assert_eq!(got.last().unwrap().body().unwrap(), b"with a file");
    }
    assert!(
        items(&mut bob, 1, QUIET).await.is_empty(),
        "each item reaches Bob once"
    );

    let ack: AuthorityAck =
        open_or_refusal(&bob.call(&revoke_device(&bob_id, &phone_id)).await).unwrap();
    assert!(!ack.deduplicated);
    await_events(&env, &q_site.stores, &bob_id, 1).await;

    r.stop().await;
    assert_eq!(
        bob.ended(WAIT).await,
        Some(Some(Outcome::TargetUnavailable)),
        "a session whose requests a lost forwarding broker carried ends"
    );

    // Q comes back with a store from before the space, and R forgets that it had it, as H does.
    let peers = || vec![q_site.as_peer(&ca), h_site.as_peer(&ca)];
    let r = r_site.start(&env, peers(), options()).await;
    wait_peered(&r, q_site.id()).await;
    wait_peered(&h, r_site.id()).await;
    let mut bob = Client::connect(h.addr, &env.ca, &bob_id).await;
    send_text(&mut bob, space, 1, b"R knows the way").await;
    alice.close().await;
    q.stop().await;
    let mut older = q_site;
    older.stores = Stores::named(&env, "q-older").await;
    let q = older.start(&env, vec![r_at_q], options()).await;
    wait_peered(&r, older.id()).await;
    bob.ended(WAIT).await;
    let mut bob = Client::connect(h.addr, &env.ca, &bob_id).await;
    let first = refused(&bob.call(&read(space)).await);
    assert_eq!(first, Outcome::TargetUnavailable);
    assert_eq!(hears(&mut bob, space).await, vec![Outcome::NotFound; 4]);
    bob.close().await;
    q.stop().await;
    r.stop().await;
    h.stop().await;
}

/// Independent witnesses remember a revocation absent from the broker's restored journals.
fn missing_revocation(principal: rtk_types::PrincipalId) -> rtk_broker::WitnessedHeads {
    let event = AuthorityEvent::Revocation {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Principal(principal),
        compromised_since: None,
        at: now(),
    };
    let entry = rtk_proto::JournalEntry::after(
        &rtk_proto::JournalHead::genesis(event.scope()),
        rtk_types::Generation(1),
        event.dedup_key().unwrap(),
        event.to_body().unwrap(),
    )
    .unwrap();
    witnessed(&[entry.head()], &log_key(37))
}

/// F8 / §19 step 3: a fail-closed R between real Q and H processes must not relay Bob's
/// writes to Q or admit a live subscription. Explicit cursor and attachment reads still
/// recover stored content through the same links, and rejected writes consume no sequence.
async fn fail_closed_relay(env: Env) {
    let ca = PeerCa::new();
    let h_org = Org::new(false);
    let r_org = Org::new(false);
    let q_site = Site::main(&env, &ca, "q.peers.test", env.org.id, "q.example");
    let r_site = Site::other(&env, &ca, "r.peers.test", r_org.id, "r.example").await;
    let h_site = Site::other(&env, &ca, "h.peers.test", h_org.id, "h.example").await;
    let anchors = [&env.org.anchor, &r_org.anchor, &h_org.anchor];
    let mut r_at_q = r_site.as_peer(&ca);
    r_at_q.orgs.insert(h_org.id);
    r_at_q.kt.extend(peer_kt([h_org.id]));
    let q_config = q_site.config(&env, &ca, &[r_at_q], &anchors, "");
    let r_config = r_site.config(
        &env,
        &ca,
        &[q_site.as_peer(&ca), h_site.as_peer(&ca)],
        &anchors,
        "[journal]\nwitnessed_heads = \"heads.rce\"",
    );
    std::fs::write(
        r_config.parent().unwrap().join("heads.rce"),
        rtk_codec::to_vec(&missing_revocation(r_org.identity().principal)).unwrap(),
    )
    .unwrap();
    let h_config = h_site.config(&env, &ca, &[r_site.as_peer(&ca)], &anchors, "");
    let q = Process::spawn(&q_config, None, false).await;
    let r = Process::spawn(&r_config, None, false).await;
    let h = Process::spawn(&h_config, None, false).await;
    assert_eq!(q.mode, "Serving");
    assert_eq!(r.mode, "FailClosed");
    assert_eq!(h.mode, "Serving");

    let alice_id = env.org.identity();
    let bob_id = h_org.identity();
    let mut alice = Client::connect(q.addr, &env.ca, &alice_id).await;
    let mut bob = Https::new(h.addr, &env.ca);
    bob.establish(&bob_id).await.unwrap();
    let space = create_space(&mut alice).await;
    let added = add_members(&mut alice, space, 0, &[&bob_id]).await;
    let stored = send_text(&mut alice, space, 1, b"stored before recovery").await;
    let read = rtk_proto::CursorRead {
        space,
        after: Seq(added),
        max: 16,
    };
    // Reading the message through H-R-Q is also the barrier proving all links are ready.
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut corr = 1;
    loop {
        let frames = bob.frames(vec![Frame::wrap(corr, &read).unwrap()]).await;
        if frames
            .iter()
            .any(|frame| frame.open::<rtk_proto::CursorEnd>().is_ok())
        {
            assert!(frames.iter().filter_map(Item::from_frame).any(|item| {
                item.body() == Some(b"stored before recovery".to_vec())
                    && item.annotation().verify(&q_site.key).is_ok()
            }));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "recovery route: {frames:?}"
        );
        corr += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let write = Frame::wrap(
        1_000,
        &message(&bob_id, space, 1, &Spec::text(), b"blocked"),
    )
    .unwrap();
    // Spec 03 §8: an unprovable journal history is an evidence gap, not an outage.
    let restore_refusal = Outcome::OutcomeUnknown {
        reason: Some(rtk_types::UnknownReason::EvidenceGap),
    };
    for _ in 0..2 {
        let frames = bob.frames(vec![write.clone()]).await;
        assert_eq!(refused(&frames[0]), restore_refusal);
    }
    let subscribe = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(added),
        }],
    };
    let frames = bob
        .frames(vec![Frame::wrap(1_001, &subscribe).unwrap()])
        .await;
    assert_eq!(refused(&frames[0]), restore_refusal);
    // The relay itself has no roster. Its recovery status may not identify
    // the private space to a device that cannot read it.
    let mut outsider = Client::connect(h.addr, &env.ca, &h_org.identity()).await;
    for target in [space, SpaceId::from_bytes(random16())] {
        let request = SessionResume {
            cursors: vec![Cursor {
                space: target,
                after: Seq(0),
            }],
        };
        assert_eq!(refused(&outsider.call(&request).await), Outcome::NotFound);
        assert_eq!(
            refused(&outsider.call(&JoinCardRead { space: target }).await),
            Outcome::NotFound
        );
    }
    outsider.close().await;
    let next = send_text(&mut alice, space, 1, b"still local").await;
    assert_eq!(
        next.annotation.statement.seq.0,
        stored.annotation.statement.seq.0 + 1
    );
    assert!(
        bob.poll(100).await.is_empty(),
        "no live delivery through fail-closed R"
    );
    let frames = bob.frames(vec![Frame::wrap(1_002, &read).unwrap()]).await;
    assert!(
        frames
            .iter()
            .filter_map(Item::from_frame)
            .any(|item| { item.body() == Some(b"still local".to_vec()) })
    );

    let chunk = b"stored attachment ciphertext".to_vec();
    let blob = rtk_crypto::sha256(&chunk);
    open_or_refusal::<Accepted>(
        &alice
            .call(&rtk_broker::blob::BlobPut {
                cards: None,
                space,
                blob,
                index: 0,
                chunk: chunk.clone(),
            })
            .await,
    )
    .unwrap();
    open_or_refusal::<Accepted>(
        &alice
            .call(&rtk_broker::blob::BlobSeal {
                space,
                blob,
                chunks: 1,
            })
            .await,
    )
    .unwrap();
    let frames = bob
        .frames(vec![
            Frame::wrap(
                1_003,
                &rtk_broker::blob::BlobGet {
                    space,
                    blob,
                    index: 0,
                },
            )
            .unwrap(),
        ])
        .await;
    // The broker between them relays cursor reads only until its own journals are complete.
    assert_eq!(refused(&frames[0]), restore_refusal);
    alice.close().await;
    h.stop().await;
    r.stop().await;
    q.stop().await;
}

/// A valid recovery read creates a route, not permission to stream content over it. Scripted
/// peers inject an unsolicited delivery on that route; R must not pass it to the home peer.
async fn fail_closed_deliveries(env: Env) {
    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "r.peers.test", env.org.id, "r.example");
    let h_org = Org::new(false);
    let q_org = Org::new(false);
    let h_key = FakePeer::key_below(site.id());
    let q_key = FakePeer::key_below(site.id());
    let h_cert = ca.issue("h.peers.test");
    let q_cert = ca.issue("q.peers.test");
    let pin = |key: &SigningKey, name: &str, org: rtk_types::OrgId| Peer {
        key: key.verifying_key(),
        name: name.into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [org].into(),
        kt: peer_kt([org]),
        handle_domains: BTreeSet::new(),
    };
    let broker = site
        .start(
            &env,
            vec![
                pin(&h_key, "h.peers.test", h_org.id),
                pin(&q_key, "q.peers.test", q_org.id),
            ],
            Start {
                trust: Some(vec![
                    env.org.anchor.clone(),
                    h_org.anchor.clone(),
                    q_org.anchor.clone(),
                ]),
                witnessed: Some(missing_revocation(env.org.identity().principal)),
                ..Start::default()
            },
        )
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::FailClosed);
    let mut h = FakePeer::connect(&site, &ca, &h_cert, h_key, None).await;
    let mut q = FakePeer::connect(&site, &ca, &q_cert, q_key, None).await;
    wait_peered(&broker, h.id).await;
    wait_peered(&broker, q.id).await;
    let bob = h_org.identity();
    let space = SpaceId::from_bytes(random16());
    let home = SessionId::from_bytes(random16());
    h.send(&forwarded(
        1,
        route(h.id, 1),
        space,
        home,
        &bob,
        Frame::wrap(
            10,
            &rtk_proto::CursorRead {
                space,
                after: Seq(0),
                max: 1,
            },
        )
        .unwrap(),
    ))
    .await;
    let Some(PeerMessage::Locate { id, .. }) = q.recv(WAIT).await else {
        panic!("the recovery read must locate its sequencer")
    };
    q.send(&PeerMessage::Located {
        id,
        relays: Some(0),
    })
    .await;
    let Some(PeerMessage::Request { id, frame, .. }) = q.recv(WAIT).await else {
        panic!("the recovery read must reach its sequencer")
    };
    let response = Frame::wrap(
        frame.corr,
        &rtk_proto::CursorEnd {
            e1_available: None,
            space,
            through: Seq(0),
        },
    )
    .unwrap();
    q.send(&PeerMessage::Response {
        id,
        frames: vec![response.clone()],
    })
    .await;
    assert_eq!(
        response_keeping(&mut h, 1, &mut Vec::new()).await,
        vec![response]
    );
    let chunk = rtk_broker::blob::BlobChunk {
        blob: [0; 32],
        index: 0,
        chunks: 1,
        chunk: b"unsolicited ciphertext".to_vec(),
    };
    q.send(&PeerMessage::Deliver {
        route: route(q.id, 2),
        device: (bob.principal, bob.device),
        frame: Frame::wrap(0, &chunk).unwrap(),
    })
    .await;
    // A response on Q's ordered connection proves R consumed the preceding delivery.
    q.send(&PeerMessage::Lookup {
        id: 3,
        identifier: rtk_kt::LookupIdentifier::Principal(bob.principal),
    })
    .await;
    // Failing closed, R says that its log cannot answer, not that nobody is listed.
    assert!(matches!(
        q.recv(WAIT).await,
        Some(PeerMessage::LookupUnavailable { id: 3 })
    ));
    assert!(
        h.recv(QUIET).await.is_none(),
        "a recovery route cannot relay unsolicited content"
    );
    drop(h);
    drop(q);
    broker.stop().await;
}

/// A forwarding broker keeps the route rules (AT-FED-9): A relays the requests a scripted peer
/// F forwards for Dave, homed at F, to B, which sequences Bob's space, and B's deliveries back
/// to F, extending the path and spending a hop each time; the same message ID again gets the
/// first answer and B sequences it once. A request whose route already passed through B (a
/// loop: A's only way on is back to B) and one with no hop left for B are refused at A and
/// never reach B. When F ends Dave's pairing, A passes it on and B's deliveries to him stop.
async fn relay_routes(env: Env) {
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let f_org = Org::new(false);
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", b_org.id, "b.example").await;
    let key = FakePeer::key_below(a_site.id());
    let cert = ca.issue("f.peers.test");
    let f_at_a = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [f_org.id].into(),
        kt: peer_kt([f_org.id]),
        handle_domains: BTreeSet::new(),
    };
    let alternate_key = FakePeer::key_below(a_site.id());
    let alternate_cert = ca.issue("other.peers.test");
    let alternate_pin = Peer {
        key: alternate_key.verifying_key(),
        name: "other.peers.test".into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        orgs: [f_org.id].into(),
        roots: vec![ca.root()],
        kt: peer_kt([f_org.id]),
        handle_domains: BTreeSet::new(),
    };
    let options = || Start {
        trust: Some(vec![
            env.org.anchor.clone(),
            b_org.anchor.clone(),
            f_org.anchor.clone(),
        ]),
        ..Start::default()
    };
    let mut a_at_b = a_site.as_peer(&ca);
    a_at_b.orgs.insert(f_org.id);
    a_at_b.kt.extend(peer_kt([f_org.id]));
    let a = a_site
        .start(
            &env,
            vec![b_site.as_peer(&ca), f_at_a, alternate_pin],
            options(),
        )
        .await;
    let b = b_site.start(&env, vec![a_at_b], options()).await;
    let mut fake = FakePeer::connect(&a_site, &ca, &cert, key, None).await;
    wait_peered(&a, fake.id).await;
    wait_peered(&a, b_site.id()).await;
    wait_peered(&b, a_site.id()).await;

    let bob_id = b_org.identity();
    let dave = f_org.identity();
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut bob).await;
    let added = add_members(&mut bob, space, 0, &[&dave]).await;
    resume(&mut bob, space, 0).await;
    items_through(&mut bob, added, WAIT).await;

    let home = SessionId::from_bytes(random16());
    let mut deliveries = Vec::new();
    let a_id = a_site.id();
    let b_id = b_site.id();
    let resume_frame = Frame::wrap(
        10,
        &SessionResume {
            cursors: vec![Cursor {
                space,
                after: Seq(0),
            }],
        },
    )
    .unwrap();
    fake.send(&forwarded(
        1,
        route(fake.id, 1),
        space,
        home,
        &dave,
        resume_frame,
    ))
    .await;
    open_or_refusal::<Accepted>(&response_keeping(&mut fake, 1, &mut deliveries).await[0]).unwrap();

    // A second pinned peer cannot displace F. First present mismatched
    // records, then a valid origin. Dave's delivery below still goes to F.
    let mut alternate = FakePeer::connect(&a_site, &ca, &alternate_cert, alternate_key, None).await;
    wait_peered(&a, alternate.id).await;
    for id in 61u8..=63 {
        let mut request = forwarded(
            id.into(),
            route(alternate.id, id),
            space,
            if id == 63 {
                SessionId::from_bytes(random16())
            } else {
                home
            },
            &dave,
            Frame::wrap(7, &read(space)).unwrap(),
        );
        if id == 61
            && let PeerMessage::Request { origin, .. } = &mut request
        {
            origin.credential = f_org.identity().credential;
        }
        alternate.send(&request).await;
        let frames = response(&mut alternate, id.into()).await;
        match id {
            61 => assert_eq!(refused(&frames[0]), Outcome::NotAdmitted),
            62 => {
                let end = frames
                    .last()
                    .unwrap()
                    .open::<rtk_proto::CursorEnd>()
                    .unwrap();
                assert_eq!((end.space, end.through), (space, Seq(added)));
            }
            _ => assert_eq!(refused(&frames[0]), Outcome::TargetUnavailable),
        }
    }
    drop(alternate);
    let send = |corr: u64, body: &[u8]| {
        Frame::wrap(corr, &message(&dave, space, 1, &Spec::text(), body)).unwrap()
    };
    fake.send(&forwarded(
        2,
        route(fake.id, 2),
        space,
        home,
        &dave,
        send(11, b"relayed"),
    ))
    .await;
    let first = response_keeping(&mut fake, 2, &mut deliveries).await;
    let accepted: SendAccepted = open_or_refusal(&first[0]).unwrap();
    accepted.annotation.verify(&b.key).expect("sequenced by B");
    fake.send(&forwarded(
        3,
        route(fake.id, 2),
        space,
        home,
        &dave,
        send(12, b"again"),
    ))
    .await;
    assert_eq!(
        response_keeping(&mut fake, 3, &mut deliveries).await,
        first,
        "a duplicate gets the first answer"
    );

    // A loop: the route claims to have come from B, A's only way on. A refuses at once rather
    // than passing it on (B would drop it, leaving A waiting out its answer time).
    let refusing = tokio::time::Instant::now();
    fake.send(&forwarded(
        4,
        Route {
            message: [4; 32],
            path: vec![b_id, fake.id],
            hops_left: MAX_HOPS - 1,
        },
        space,
        home,
        &dave,
        send(13, b"looped"),
    ))
    .await;
    assert_eq!(
        refused(&response_keeping(&mut fake, 4, &mut deliveries).await[0]),
        Outcome::TargetUnavailable
    );
    // No hop left for B.
    fake.send(&forwarded(
        5,
        Route {
            message: [5; 32],
            path: vec![fake.id],
            hops_left: 1,
        },
        space,
        home,
        &dave,
        send(14, b"spent"),
    ))
    .await;
    assert_eq!(
        refused(&response_keeping(&mut fake, 5, &mut deliveries).await[0]),
        Outcome::TargetUnavailable
    );
    assert!(
        refusing.elapsed() < Duration::from_secs(10),
        "refused at A, not after waiting on B ({:?})",
        refusing.elapsed()
    );

    let seen = items_through(&mut bob, accepted.annotation.statement.seq.0, WAIT).await;
    assert_eq!(seen.len(), 1, "B sequenced one message: {seen:?}");
    assert_eq!(seen[0].seq(), accepted.annotation.statement.seq.0);
    assert_eq!(seen[0].body().unwrap(), b"relayed");
    assert!(
        items(&mut bob, 1, QUIET).await.is_empty(),
        "nothing else was sequenced"
    );

    // B's deliveries reach F through A: the path names B then A, with a hop spent.
    let relayed = accepted.annotation.statement.seq.0;
    let delivered_seqs = |deliveries: &[PeerMessage]| -> Vec<u64> {
        let mut seqs = Vec::new();
        for message in deliveries {
            if let PeerMessage::Deliver {
                route,
                device,
                frame,
            } = message
            {
                assert_eq!(*device, (dave.principal, dave.device));
                assert_eq!(route.path, vec![b_id, a_id]);
                assert_eq!(route.hops_left, MAX_HOPS - 1);
                if let Some(item) = Item::from_frame(frame) {
                    seqs.push(item.seq());
                }
            }
        }
        seqs
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    while !delivered_seqs(&deliveries).contains(&relayed) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match fake.recv(remaining).await {
            Some(message) => deliveries.push(message),
            None => break,
        }
    }
    // Anything delivered twice would follow soon after.
    while let Some(message) = fake.recv(QUIET).await {
        deliveries.push(message);
    }
    let delivered = delivered_seqs(&deliveries);
    let mut once = delivered.clone();
    once.dedup();
    assert_eq!(once, delivered, "each delivery once: {delivered:?}");
    assert!(
        delivered.contains(&relayed),
        "Dave's own message comes back: {delivered:?}"
    );

    fake.send(&PeerMessage::Ended {
        device: (dave.principal, dave.device),
        session: home,
    })
    .await;
    tokio::time::sleep(QUIET).await;
    send_text(&mut bob, space, 1, b"after the end").await;
    while let Some(message) = fake.recv(QUIET).await {
        assert!(
            !matches!(message, PeerMessage::Deliver { .. }),
            "nothing for a pairing that ended: {message:?}"
        );
    }

    // A learns that the root of Dave's org is declared stolen, so it cannot check him for now. That is
    // no word about his request.
    let declared = rtk_identity::RootCompromiseStatement {
        org: f_org.id,
        root: f_org.root.verifying_key(),
        compromised_since: rtk_types::Timestamp::UNIX_EPOCH,
    };
    let declared = Signed::sign(declared, &f_org.root).unwrap();
    let statement = rtk_identity::OrgRootStatement::Compromise(declared);
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let taken = alice.call(&OrgRootSubmit { statement }).await;
    let _: AuthorityAck = open_or_refusal(&taken).unwrap();
    let later = SessionId::from_bytes(random16());
    let frame = Frame::wrap(15, &read(space)).unwrap();
    fake.send(&forwarded(6, route(fake.id, 6), space, later, &dave, frame))
        .await;
    assert_eq!(
        refused(&response_keeping(&mut fake, 6, &mut deliveries).await[0]),
        Outcome::TargetUnavailable
    );
    alice.close().await;
    bob.close().await;
    drop(fake);
    a.stop().await;
    b.stop().await;
}

/// A wake in a space that another organization's server orders reaches a phone without a session
/// (§5, §11.4): its own home, where it registered, sends the ping, which names itself only.
async fn partner_ping(env: Env) {
    let push = std::sync::Arc::new(rtk_broker::RecordingPush::new());
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", b_org.id, "b.example").await;
    let options = || Start {
        limits: rtk_broker::config::Limits {
            wake_window_ms: 1,
            ..rtk_broker::config::Limits::default()
        },
        ..Pair::options(&env, &b_org)
    };
    let a = a_site
        .start(&env, vec![b_site.as_peer(&ca)], options())
        .await;
    let sends = Start {
        push: Some(push.clone()),
        ..options()
    };
    let b = b_site.start(&env, vec![a_site.as_peer(&ca)], sends).await;
    wait_peered(&a, b_site.id()).await;
    wait_peered(&b, a_site.id()).await;
    let (alice_id, bob_id) = (env.org.identity(), b_org.identity());
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let register = rtk_broker::wire::PushRegister {
        platform: rtk_broker::wire::PushPlatform::Apns,
        token: b"device-token".to_vec(),
    };
    let _: rtk_broker::wire::Accepted = open_or_refusal(&bob.call(&register).await).unwrap();
    // The home vouches for the device, so the sequencer knows whose it is.
    upgrade_journal(&mut bob, &bob_id, space, a.id).await;
    let wake = |level| Spec::text().wake(level, [bob_id.principal]);
    let says = async |client: &mut Client, spec: &Spec, body: &[u8]| {
        let sent = message(&client.id, space, current_epoch(space), spec, body);
        client.call(&sent).await
    };
    let urgent = rtk_types::WakeLevel::Normal;
    let _: SendAccepted =
        open_or_refusal(&says(&mut alice, &wake(urgent), b"online").await).unwrap();
    tokio::time::sleep(QUIET).await;
    assert!(push.pings().is_empty(), "a live session needs no ping");

    bob.close().await;
    tokio::time::sleep(QUIET).await;
    let _: SendAccepted =
        open_or_refusal(&says(&mut alice, &Spec::text(), b"quiet").await).unwrap();
    tokio::time::sleep(QUIET).await;
    assert!(push.pings().is_empty(), "nothing that wakes nobody");
    let _: SendAccepted =
        open_or_refusal(&says(&mut alice, &wake(urgent), b"asleep").await).unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while push.pings().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let pings = push.pings();
    assert_eq!(pings.len(), 1);
    assert_eq!(pings[0].device, (bob_id.principal, bob_id.device));
    assert_eq!(pings[0].broker, b.id, "the server that the device asks");
    alice.close().await;
    a.stop().await;
    b.stop().await;
}

/// A child request whose parent another broker sequenced (AUTH-6.4-ANCESTRY): Bob's child, sent
/// at B in his own space, names Alice's root request sequenced at A; B accepts it with the
/// parent's annotation signed by A and the parent's header, and refuses it without that proof,
/// with an annotation signed by an unpinned key, with the receipt of another request, or with a
/// wrong hop count.
async fn cross_broker_ancestry(env: Env) {
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let alice_space = create_space(&mut alice).await;
    let bob_space = create_space(&mut bob).await;

    let root = Spec::request(EffectClass::E1);
    let root_message = message(&alice_id, alice_space, 0, &root, b"root");
    let parent_header = root_message.header.clone();
    let accepted: SendAccepted = open_or_refusal(&alice.call(&root_message).await).unwrap();
    let other = Spec::request(EffectClass::E1);
    let other_message = message(&alice_id, alice_space, 0, &other, b"other");
    let other_accepted: SendAccepted = open_or_refusal(&alice.call(&other_message).await).unwrap();

    let child = |hops: u32| {
        let mut spec = Spec::request(EffectClass::E1);
        spec.parent = Some((root.request, parent_header.statement.ancestry_digest, hops));
        message(&bob_id, bob_space, 0, &spec, b"child")
    };
    let proof = ParentProof {
        vouched: Vec::new(),
        annotation: accepted.annotation.clone(),
        header: parent_header.clone(),
    };

    assert_eq!(
        refused(&bob.call(&child(0)).await),
        Outcome::PolicyDenied,
        "without the parent's receipt"
    );
    let forged = ParentProof {
        vouched: Vec::new(),
        annotation: Signed::sign(
            accepted.annotation.statement.clone(),
            &SigningKey::generate(&mut OsRng, KeyClass::Broker),
        )
        .unwrap(),
        header: parent_header.clone(),
    };
    let mismatched = ParentProof {
        vouched: Vec::new(),
        annotation: other_accepted.annotation.clone(),
        header: parent_header.clone(),
    };
    for (what, parent) in [
        ("forged", forged),
        ("another request's receipt", mismatched),
    ] {
        let mut carried = child(0);
        carried.parent_proof = Some(Box::new(parent.clone()));
        let relay = rtk_broker::wire::RelayedSend {
            message: Signed::sign(carried, &bob_id.key).unwrap(),
            certificate: bob_id.certificate.clone(),
            credential: bob_id.credential.clone(),
        };
        assert_eq!(
            refused(&bob.call(&relay).await),
            Outcome::PolicyDenied,
            "{what}"
        );
        let reply = bob
            .call(&ChildSend {
                message: child(0),
                parent,
            })
            .await;
        assert_eq!(refused(&reply), Outcome::PolicyDenied, "{what}");
    }
    let reply = bob
        .call(&ChildSend {
            message: child(1),
            parent: proof.clone(),
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::PolicyDenied,
        "hop count must be parent + 1"
    );
    let reply = bob
        .call(&ChildSend {
            message: child(0),
            parent: proof,
        })
        .await;
    let child_accepted: SendAccepted = open_or_refusal(&reply).unwrap();
    child_accepted
        .annotation
        .verify(&pair.b.key)
        .expect("sequenced by B, its space's sequencer");

    alice.close().await;
    bob.close().await;
    pair.stop().await;
}

/// The same federation between two `rtk-broker` processes configured through their files
/// (TRN-5-FED): each `[federation]` section names the peer listener, the peer certificate and
/// key, and the pinned peer's broker key, name, address, CA, orgs and handle domains. Once the
/// link is up, Bob's broker forwards his subscription to Alice's, which sequences their space,
/// and their messages cross both ways.
async fn configured_processes(env: Env) {
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let a_state = env.path("a");
    let b_state = env.path("b");
    let mut sites = Vec::new();
    for (state, name) in [(&a_state, "a.peers.test"), (&b_state, "b.peers.test")] {
        broker_directory(state);
        let key = rtk_broker::BrokerKeys::load_or_create(state, "rtk.broker.kt")
            .unwrap()
            .verifying_key();
        let cert = ca.issue(name);
        std::fs::write(state.join("peer-cert.pem"), &cert.cert_pem).unwrap();
        private_file(&state.join("peer-key.pem"), cert.key_pem().as_bytes());
        std::fs::write(state.join("peer-ca.pem"), ca.root_pem()).unwrap();
        sites.push((name, key, rtk_testkit::free_port()));
    }
    let section = |own: usize, peer: usize, org: rtk_types::OrgId, domain: &str| {
        let port = sites[own].2;
        let (name, key, peer_port) = sites[peer];
        let state = if own == 0 { &a_state } else { &b_state };
        std::fs::write(
            state.join("peer-kt.rce"),
            rtk_codec::to_vec(&peer_kt([org])).unwrap(),
        )
        .unwrap();
        format!(
            "[federation]\nlisten = \"127.0.0.1:{port}\"\n\
             tls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n\
             [[federation.peers]]\nkey = \"{}\"\nname = \"{name}\"\n\
             address = \"127.0.0.1:{peer_port}\"\nca = \"peer-ca.pem\"\n\
             orgs = [\"{org}\"]\nhandle_domains = [\"{domain}\"]\nkt = \"peer-kt.rce\"\n",
            data_encoding::HEXLOWER.encode(&key.to_bytes())
        )
    };
    let anchors = [&env.org.anchor, &b_org.anchor];
    let a_config = write_config_for(
        &env,
        &a_state,
        &Stores::main(&env),
        &anchors,
        &section(0, 1, b_org.id, "b.example"),
    );
    let b_config = write_config_for(
        &env,
        &b_state,
        &Stores::named(&env, "b").await,
        &anchors,
        &section(1, 0, env.org.id, "a.example"),
    );
    let a = Process::spawn(&a_config, None, false).await;
    let b = Process::spawn(&b_config, None, false).await;
    let a_key = sites[0].1;

    let alice_id = env.org.identity();
    let bob_id = b_org.identity();
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(b.addr, &env.ca, &bob_id).await;
    let space = create_space(&mut alice).await;
    let added = add_members(&mut alice, space, 0, &[&bob_id]).await;
    resume(&mut alice, space, 0).await;
    items_through(&mut alice, added, WAIT).await;
    let subscribe = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(0),
        }],
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let reply = bob.call(&subscribe).await;
        if reply.open::<Accepted>().is_ok() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the brokers peered ({})",
            refused(&reply)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let welcome = items_through(&mut bob, added, WAIT).await;
    assert!(
        matches!(welcome.as_slice(), [Item::Welcome(_)]),
        "{welcome:?}"
    );

    let from_alice = send_text(&mut alice, space, 1, b"over the link").await;
    let seq = from_alice.annotation.statement.seq.0;
    let got = items_through(&mut bob, seq, WAIT).await;
    assert_seqs(&got, &a_key, &[seq]);
    assert_eq!(got[0].body().unwrap(), b"over the link");
    let from_bob = send_text(&mut bob, space, 1, b"and back").await;
    from_bob.annotation.verify(&a_key).expect("sequenced by A");
    let got = items_through(&mut alice, from_bob.annotation.statement.seq.0, WAIT).await;
    assert_eq!(got.last().unwrap().body().unwrap(), b"and back");

    alice.close().await;
    bob.close().await;
    a.stop().await;
    b.stop().await;
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

    /// A peer's bytes are untrusted input: decoding arbitrary bytes as a link message never
    /// panics, and a route header round-trips exactly.
    #[test]
    fn link_messages_decode_without_panicking(
        bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048),
        message in proptest::prelude::any::<[u8; 32]>(),
        path in proptest::collection::vec(proptest::prelude::any::<[u8; 32]>(), 0..9),
        hops_left in proptest::prelude::any::<u8>(),
        id in proptest::prelude::any::<u64>(),
    ) {
        let _ = PeerMessage::decode(&bytes);
        let request = PeerMessage::Deliver {
            route: Route {
                message,
                path: path.into_iter().map(BrokerId).collect(),
                hops_left,
            },
            device: (rtk_types::PrincipalId::from_bytes([6; 16]),rtk_types::DeviceId::from_bytes([7; 16])),
            frame: Frame::wrap(
                id,
                &rtk_broker::wire::Accepted {
                    seq: None,
                    data: None,
                },
            )
            .unwrap(),
        };
        let encoded = request.encode().unwrap();
        proptest::prop_assert_eq!(PeerMessage::decode(&encoded).unwrap(), request);
        let mut truncated = encoded;
        truncated.pop();
        proptest::prop_assert!(PeerMessage::decode(&truncated).is_err());
    }
}

/// A scripted mTLS peer sends four times the authority lane capacity before its barrier.
/// Reconnection advertises the last applied batch instead of starting at journal position 1.
async fn large_snapshot(env: Env) {
    let ca = PeerCa::new();
    let foreign = Org::new(false);
    let site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let peer = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [foreign.id].into(),
        kt: peer_kt([foreign.id]),
        handle_domains: Default::default(),
    };
    let broker = site
        .start(
            &env,
            vec![peer.clone()],
            Start {
                trust: Some(vec![env.org.anchor.clone(), foreign.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;

    let identity = foreign.identity();
    let scope = Scope::Principal(identity.principal);
    let mut fake = FakePeer::connect_unsynced(&site, &ca, &cert, key.clone()).await;
    for index in 1..=1050u64 {
        let event = AuthorityEvent::Revocation {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: identity.principal,
                device: rtk_types::DeviceId::from_bytes(random16()),
            },
            compromised_since: None,
            at: now(),
        };
        fake.send(&PeerMessage::Authority {
            issuer: None,
            route: Route {
                message: event.dedup_key().unwrap().0,
                path: vec![fake.id],
                hops_left: MAX_HOPS,
            },
            credential: Box::new(identity.credential.clone()),
            event: Box::new(event),
        })
        .await;
        if index % 128 == 0 || index == 1050 {
            fake.send(&PeerMessage::AuthorityPosition {
                positions: [(scope, (index, rtk_proto::EntryHash([1; 32])))].into(),
            })
            .await;
        }
    }
    fake.send(&PeerMessage::AuthoritySynced).await;
    fake.finish_sync().await.expect("snapshot replay handshake");
    assert!(fake.recv(WAIT).now_or_never().flatten().is_none());
    wait_peered(&broker, fake.id).await;
    assert_eq!(
        env.query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            &[SqlParam::Bytes(rtk_codec::to_vec(&scope).unwrap())]
        )
        .await,
        1050
    );
    drop(fake);
    broker.stop().await;
    let broker = site
        .start(
            &env,
            vec![peer.clone()],
            Start {
                trust: Some(vec![env.org.anchor.clone(), foreign.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let mut fake = FakePeer::connect_unsynced(&site, &ca, &cert, key.clone()).await;
    fake.finish_sync().await.expect("resumed replay handshake");
    assert!(fake.recv(WAIT).now_or_never().flatten().is_none());
    assert_eq!(
        fake.resumed.get(&scope),
        Some(&(1050, rtk_proto::EntryHash([1; 32])))
    );
    fake.send(&PeerMessage::AuthoritySynced).await;
    wait_peered(&broker, fake.id).await;
    drop(fake);
    broker.stop().await;

    // A changed peer entitlement must replay previously filtered events, even if the peer's
    // broker key and journal position did not change.
    let mut peer = peer;
    peer.orgs = [foreign.id, env.org.id].into();
    peer.kt = peer_kt([foreign.id, env.org.id]);
    let broker = site
        .start(
            &env,
            vec![peer],
            Start {
                trust: Some(vec![env.org.anchor.clone(), foreign.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let fake = FakePeer::connect(&site, &ca, &cert, key, None).await;
    assert!(
        fake.resumed.is_empty(),
        "pin changes invalidate old checkpoints"
    );
    drop(fake);
    broker.stop().await;
}

/// The sender must replay exactly the unseen suffix of the same journal, and start over
/// when a receiver's position is beyond the head or names different journal content.
async fn sender_resume(env: Env) {
    let ca = PeerCa::new();
    let foreign = Org::new(false);
    let site = Site::main(&env, &ca, "resume.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let peer = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [foreign.id].into(),
        kt: peer_kt([foreign.id]),
        handle_domains: Default::default(),
    };
    let broker = site
        .start(&env, vec![peer], Pair::options(&env, &foreign))
        .await;
    let identity = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &identity).await;
    let scope = Scope::Principal(identity.principal);
    let mut partial = None;
    for index in 1..=300 {
        open_or_refusal::<AuthorityAck>(
            &client
                .call(&RevokeSubmit {
                    id: RevocationId::from_bytes(random16()),
                    target: RevocationTarget::Device {
                        principal: identity.principal,
                        device: rtk_types::DeviceId::from_bytes(random16()),
                    },
                    compromised_since: None,
                    requested_at: now(),
                })
                .await,
        )
        .unwrap();
        if index == 200 {
            partial = Some(env.journal_head(Db::Authority, scope).await);
        }
    }
    // Scopes containing no revocations must not add checkpoint writes or resume keys.
    for _ in 0..20 {
        create_space(&mut client).await;
    }
    let head = env.journal_head(Db::Authority, scope).await;
    let partial = partial.unwrap();
    assert_eq!(head.position - partial.position, 100);
    for (position, expected) in [
        (None, 300usize),
        (Some((partial.position, partial.hash)), 100),
        (Some((head.position, head.hash)), 0),
        (Some((head.position + 1, head.hash)), 300),
        (Some((head.position, partial.hash)), 300),
    ] {
        let mut fake = FakePeer::connect_resuming(
            &site,
            &ca,
            &cert,
            key.clone(),
            position
                .map(|position| [(scope, position)].into())
                .unwrap_or_default(),
        )
        .await;
        let mut received = 0;
        while let Some(message) = fake.recv(Duration::from_millis(100)).await {
            assert!(matches!(message, PeerMessage::Authority { .. }));
            received += 1;
        }
        assert_eq!(received, expected, "resume {position:?}");
        assert_eq!(fake.checkpoint_batches, expected.div_ceil(128));
        if expected > 0 {
            assert_eq!(
                fake.checkpoints,
                [(scope, (head.position, head.hash))].into()
            );
        }
        drop(fake);
        let deadline = tokio::time::Instant::now() + WAIT;
        while broker
            .running
            .peered(BrokerId::from_key(&key.verifying_key()))
        {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    // Checkpoints also coalesce across scope boundaries, not only within a large scope.
    for _ in 0..20 {
        let id = env.org.identity();
        let mut other = Client::connect(broker.addr, &env.ca, &id).await;
        open_or_refusal::<AuthorityAck>(
            &other
                .call(&RevokeSubmit {
                    id: RevocationId::from_bytes(random16()),
                    target: RevocationTarget::Device {
                        principal: id.principal,
                        device: rtk_types::DeviceId::from_bytes(random16()),
                    },
                    compromised_since: None,
                    requested_at: now(),
                })
                .await,
        )
        .unwrap();
        other.close().await;
    }
    let fake = FakePeer::connect_resuming(
        &site,
        &ca,
        &cert,
        key,
        [(scope, (head.position, head.hash))].into(),
    )
    .await;
    assert_eq!(fake.checkpoints.len(), 20);
    assert_eq!(
        fake.checkpoint_batches, 1,
        "one checkpoint batch across twenty scopes"
    );
    drop(fake);
    client.close().await;
    broker.stop().await;
}

async fn real_snapshot(env: Env) {
    let ca = PeerCa::new();
    let foreign = Org::new(false);
    let a_site = Site::main(&env, &ca, "snapshot-a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "snapshot-b.peers.test", foreign.id, "b.example").await;
    let a = Box::pin(env.start_with(
        &a_site.stores,
        a_site.seed,
        Pair::options(&env, &foreign),
        None,
    ))
    .await;
    let identity = env.org.identity();
    let mut client = Client::connect(a.addr, &env.ca, &identity).await;
    for _ in 0..1050 {
        open_or_refusal::<AuthorityAck>(
            &client
                .call(&RevokeSubmit {
                    id: RevocationId::from_bytes(random16()),
                    target: RevocationTarget::Device {
                        principal: identity.principal,
                        device: rtk_types::DeviceId::from_bytes(random16()),
                    },
                    compromised_since: None,
                    requested_at: now(),
                })
                .await,
        )
        .unwrap();
    }
    client.close().await;
    a.stop().await;
    rtk_testkit::with_paused_time(async {
        // Start the accepting (higher-ID) peer first, then the dialer, so reconnect backoff
        // needs no clock advancement. Replay and readiness run with time held stationary.
        let a = Box::pin(a_site.start(
            &env,
            vec![b_site.as_peer(&ca)],
            Pair::options(&env, &foreign),
        ));
        let b = Box::pin(b_site.start(
            &env,
            vec![a_site.as_peer(&ca)],
            Pair::options(&env, &foreign),
        ));
        let (a, b) = if a_site.id() < b_site.id() {
            let b = b.await;
            (a.await, b)
        } else {
            let a = a.await;
            (a, b.await)
        };
        wait_peered(&a, b_site.id()).await;
        wait_peered(&b, a_site.id()).await;
        let scope = Scope::Principal(identity.principal);
        assert_eq!(
            env.query_count_in(
                &b_site.stores,
                Db::Authority,
                "SELECT count(*) FROM journal_entries WHERE scope = $1",
                &[SqlParam::Bytes(rtk_codec::to_vec(&scope).unwrap())]
            )
            .await,
            1050
        );
        a.stop().await;
        b.stop().await;
    })
    .await;
}

/// Two real brokers stream ciphertext in both directions through a TCP relay. Pausing the
/// relay after subscription fills both socket buffers without filling either bounded lane.
/// Neither link loop can read or run its idle timer while writing: the write deadline must
/// reset both links, even though the TCP connections remain open (§18.6 partition recovery).
async fn blocked_writes(env: Env) {
    let ca = PeerCa::new();
    let foreign = Org::new(false);
    let a_site = Site::main(&env, &ca, "blocked-a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "blocked-b.peers.test", foreign.id, "b.example").await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let listener = socket.listen(8).unwrap();
    let address = listener.local_addr().unwrap();
    let target = if a_site.id() < b_site.id() {
        b_site.address()
    } else {
        a_site.address()
    };
    let (pause_tx, pause_rx) = tokio::sync::oneshot::channel();
    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let stop = tokio_util::sync::CancellationToken::new();
    let cancelled = stop.clone();
    let relay = tokio::spawn(async move {
        let (mut incoming, _) = listener.accept().await.unwrap();
        started_rx.await.unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut outgoing = socket.connect(target).await.unwrap();
        tokio::select! {
            result = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing) => {
                panic!("the link ended before the test stalled it: {result:?}");
            }
            _ = pause_rx => {}
        }
        paused_tx.send(()).unwrap();
        cancelled.cancelled().await;
        drop((incoming, outgoing, listener));
    });
    let mut a_peer = b_site.as_peer(&ca);
    let mut b_peer = a_site.as_peer(&ca);
    a_peer.address = address;
    b_peer.address = address;
    let a = a_site
        .start(&env, vec![a_peer], Pair::options(&env, &foreign))
        .await;
    let b = b_site
        .start(&env, vec![b_peer], Pair::options(&env, &foreign))
        .await;
    started_tx.send(()).unwrap();
    wait_peered(&a, b_site.id()).await;
    wait_peered(&b, a_site.id()).await;
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(b.addr, &env.ca, &foreign.identity()).await;
    let a_reader = env.org.identity();
    let b_reader = foreign.identity();
    let mut at_a = Client::connect(a.addr, &env.ca, &a_reader).await;
    let mut at_b = Client::connect(b.addr, &env.ca, &b_reader).await;
    let (a_space, _) = space_with(&mut alice, &mut [&mut at_b]).await;
    let (b_space, _) = space_with(&mut bob, &mut [&mut at_a]).await;
    pause_tx.send(()).unwrap();
    paused_rx.await.unwrap();
    let started = tokio::time::Instant::now();
    let flood = |mut client: Client, space| async move {
        for _ in 0..64 {
            send_text(&mut client, space, 1, &vec![7; 128 << 10]).await;
        }
        client
    };
    let (alice, bob) = tokio::join!(flood(alice, a_space), flood(bob, b_space));
    // 25 s is below the 40 s idle deadline. Without a write deadline these sockets wedge.
    while a.running.peered(b_site.id()) || b.running.peered(a_site.id()) {
        assert!(
            started.elapsed() < Duration::from_secs(25),
            "blocked federation writes must reset both links"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    alice.close().await;
    bob.close().await;
    at_a.close().await;
    at_b.close().await;
    a.stop().await;
    b.stop().await;
    stop.cancel();
    relay.await.unwrap();
}

/// §12.9, §18.1: Alice, homed at A, writes to Bob, homed at B. Her broker hands each step to his,
/// which keeps the introduction like any other; he answers at his own broker. Nobody learns more
/// that way than at one broker, and an org that no peer homes is as unknown as a stranger.
async fn introduction_across(env: Env) {
    use rtk_broker::wire::{
        AcrossRequest, IntroductionAcross, IntroductionCardPublish, IntroductionCardRead,
        IntroductionCards, IntroductionContent, IntroductionList, IntroductionRead,
        IntroductionStep, IntroductionSubmit, Introductions,
    };
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let eve_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut eve = Client::connect(pair.a.addr, &env.ca, &eve_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let card = IntroductionCardPublish {
        card: b"an opaque card".to_vec(),
    };
    open_or_refusal::<Accepted>(&bob.call(&card).await).unwrap();

    let to = bob_id.principal;
    let id = rtk_types::IntroductionId::from_bytes(random16());
    let across = |org, request| IntroductionAcross { org, request };
    let cards = |principal| AcrossRequest::Cards(IntroductionCardRead { principal });
    let read = || AcrossRequest::Read(IntroductionRead { recipient: to, id });
    let step = |step| {
        AcrossRequest::Submit(IntroductionSubmit {
            recipient: to,
            id,
            step,
        })
    };
    // Asked at her own broker, he is nobody.
    let here = alice.call(&IntroductionCardRead { principal: to }).await;
    assert_eq!(refused(&here), Outcome::NotFound);
    let found: IntroductionCards =
        open_or_refusal(&alice.call(&across(pair.b_org.id, cards(to))).await).unwrap();
    assert_eq!(found.cards[0].0, bob_id.device);
    let nobody = rtk_types::PrincipalId::from_bytes(random16());
    for (org, principal) in [
        (pair.b_org.id, nobody),
        (Org::new(false).id, to),
        (env.org.id, to),
    ] {
        let reply = alice.call(&across(org, cards(principal))).await;
        assert_eq!(refused(&reply), Outcome::NotFound);
    }

    let sealed = across(
        pair.b_org.id,
        step(IntroductionStep::Introduce(b"invitation".to_vec().into())),
    );
    for _ in 0..2 {
        open_or_refusal::<Accepted>(&alice.call(&sealed).await).unwrap();
    }
    let listed: Introductions = open_or_refusal(&bob.call(&IntroductionList {}).await).unwrap();
    assert_eq!(listed.introductions.len(), 1);
    assert_eq!(listed.introductions[0].sender, alice_id.principal);
    let held: IntroductionContent =
        open_or_refusal(&bob.call(&IntroductionRead { recipient: to, id }).await).unwrap();
    assert_eq!(held.introduction.unwrap().as_ref(), b"invitation");
    // Somebody else of the same org cannot tell that it exists.
    let others = eve.call(&across(pair.b_org.id, read())).await;
    assert_eq!(refused(&others), Outcome::NotFound);
    // Its sender does not answer for him.
    let forged = step(IntroductionStep::Answer(b"yes".to_vec().into()));
    let forged = alice.call(&across(pair.b_org.id, forged)).await;
    assert_eq!(refused(&forged), Outcome::PolicyDenied);

    let answer = IntroductionSubmit {
        recipient: to,
        id,
        step: IntroductionStep::Answer(b"offer".to_vec().into()),
    };
    open_or_refusal::<Accepted>(&bob.call(&answer).await).unwrap();
    let sent: IntroductionContent =
        open_or_refusal(&alice.call(&across(pair.b_org.id, read())).await).unwrap();
    assert_eq!(sent.answer.unwrap().as_ref(), b"offer");
    let welcome = step(IntroductionStep::Welcome(b"welcome".to_vec().into()));
    let welcome = alice.call(&across(pair.b_org.id, welcome)).await;
    open_or_refusal::<Accepted>(&welcome).unwrap();
    let joined = IntroductionSubmit {
        recipient: to,
        id,
        step: IntroductionStep::Joined,
    };
    open_or_refusal::<Accepted>(&bob.call(&joined).await).unwrap();
    let ended: IntroductionContent =
        open_or_refusal(&alice.call(&across(pair.b_org.id, read())).await).unwrap();
    assert!(ended.joined && ended.ended);

    // Only the space at A is shared. A must still have Bob on the roster
    // and his admission must identify B as his home (§12.9).
    use rtk_proto::{
        ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    };
    let publication = pair.b_org.sign_kt(KtPublication {
        org: pair.b_org.id,
        entry: kt_entry_of(to, &bob_id.credential, &[&bob_id.certificate]),
        previous: None,
        journal: 0,
        issued_at: now(),
    });
    open_or_refusal::<KtPublished>(&bob.call(&KtPublish { publication }).await).unwrap();
    let space = create_space(&mut alice).await;
    let addition = permitted_commit(&alice_id, &bob_id, space, 0, pair.a_site.id());
    open_or_refusal::<SendAccepted>(&alice.call(&addition).await).unwrap();
    let manifest = ConsentManifest {
        principal: to,
        version: 1,
        base_version: None,
        issued_at: now(),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Contact,
                ConsentDecision::Deny,
                None,
                ConsentScope::Global,
                None,
                false,
                None,
                None,
            )
            .unwrap(),
        ],
    };
    let filter = rtk_broker::wire::ConsentFilterSubmit {
        version: 1,
        projection: consent_filter(&bob_id, pair.b.id, manifest),
    };
    open_or_refusal::<AuthorityAck>(&bob.call(&filter).await).unwrap();
    let from_member = || {
        across(
            pair.b_org.id,
            AcrossRequest::Submit(IntroductionSubmit {
                recipient: to,
                id: rtk_types::IntroductionId::from_bytes(random16()),
                step: IntroductionStep::FromPartnerSpace {
                    shared_space: space,
                    sequencer: pair.a_site.id(),
                    sealed: b"group".to_vec().into(),
                },
            }),
        )
    };
    assert_eq!(
        refused(&eve.call(&from_member()).await),
        Outcome::DeclinedByRecipientPolicy
    );
    open_or_refusal::<Accepted>(&alice.call(&from_member()).await).unwrap();
    let removal = commit(&alice_id, space, 1, Generation(1), &[], &[bob_id.device]);
    open_or_refusal::<SendAccepted>(&alice.call(&removal).await).unwrap();
    assert_eq!(
        refused(&alice.call(&from_member()).await),
        Outcome::DeclinedByRecipientPolicy
    );

    for client in [alice, eve, bob] {
        client.close().await;
    }
    pair.stop().await;
}

/// A device-signed question of `client` to a domain of the broker.
async fn question<T: rtk_proto::Statement + serde::Serialize>(
    client: &mut Client,
    op: &str,
    statement: T,
) -> Frame {
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: op.into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(statement, &client.id.key).unwrap()).unwrap(),
    });
    client.call_frame(frame).await
}

/// §4.6, §8.5, §18.1: Bob is homed at B and a member of a space at A and of one at B. Each broker
/// answers for its own space under its own key, through the broker he is connected to. A question
/// about both at once is answered by neither.
async fn endpoint_questions(env: Env) {
    use rtk_broker::endpoint_evidence::{EvidencePage, SyncRequest};
    use rtk_broker::endpoint_feeds::{FeedQuery, FeedSnapshot};
    use rtk_broker::endpoint_state::{DeviceState, StartupEvidence, StartupQuery};
    let pair = Pair::new(&env).await;
    let alice_id = env.org.identity();
    let bob_id = pair.b_org.identity();
    let mut alice = Client::connect(pair.a.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(pair.b.addr, &env.ca, &bob_id).await;
    let (at_a, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let at_b = create_space(&mut bob).await;
    let nonce = || -> [u8; 32] { [random16(), random16()].concat().try_into().unwrap() };

    let feeds = |spaces: Vec<SpaceId>| FeedQuery {
        control_after: None,
        nonce: nonce(),
        device: bob_id.device,
        spaces,
        cursors: Vec::new(),
    };
    for (space, signer) in [(at_a, &pair.a.key), (at_b, &pair.b.key)] {
        let query = feeds(vec![space]);
        let asked = query.nonce;
        let reply = question(&mut bob, "endpoint.feeds", query).await;
        let snapshot: Signed<FeedSnapshot> = rtk_codec::from_slice(&reply.body).unwrap();
        let snapshot = snapshot.verify(signer).unwrap();
        assert_eq!((snapshot.nonce, &snapshot.spaces), (asked, &vec![space]));

        let burns = rtk_broker::burn_feed::Query {
            witnessed: None,
            space,
            after: 0,
            nonce: nonce(),
        };
        let reply = question(&mut bob, "burn.sync", burns).await;
        let page: Signed<rtk_broker::burn_feed::Page> = rtk_codec::from_slice(&reply.body).unwrap();
        assert_eq!(page.verify(signer).unwrap().query.space, space);

        let evidence = SyncRequest {
            space,
            nonce: nonce(),
            after: 0,
        };
        let reply = question(&mut bob, "endpoint.evidence", evidence).await;
        let page: EvidencePage = rtk_codec::from_slice(&reply.body).unwrap();
        assert_eq!(page.head.verify(signer).unwrap().space, space);
    }
    let both = question(&mut bob, "endpoint.feeds", feeds(vec![at_a, at_b])).await;
    assert_eq!(refused(&both), Outcome::NotFound);

    // A knows of Bob's device what it sent there, and nothing of where he registers.
    let state = DeviceState {
        device: bob_id.device,
        generation: 3,
        epochs: vec![(at_a, 0)],
    };
    let query = StartupQuery {
        nonce: nonce(),
        local: Signed::sign(state, &bob_id.key).unwrap(),
    };
    let asked = query.nonce;
    let reply = question(&mut bob, "endpoint.startup", query).await;
    let evidence: Signed<StartupEvidence> = rtk_codec::from_slice(&reply.body).unwrap();
    let evidence = evidence.verify(&pair.a.key).unwrap();
    assert_eq!((evidence.nonce, evidence.generation), (asked, 0));
    assert_eq!(evidence.epochs[0].space, at_a);

    alice.close().await;
    bob.close().await;
    pair.stop().await;
}

/// Serves `note` as the head of an org's log over HTTPS, witnessed anew at each request.
async fn served_log(env: &Env, note: rtk_kt::CheckpointNote) -> rtk_broker::LogSource {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let certificate = env.ca.issue_localhost();
    let tls = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(certificate.server_config()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut stream) = tls.accept(tcp).await else {
                continue;
            };
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") {
                match stream.read_u8().await {
                    Ok(byte) => asked.push(byte),
                    Err(_) => break,
                }
            }
            if !asked.starts_with(b"GET /v1/kt/checkpoint ") {
                continue;
            }
            let body = refresh_peer_note(&note, now());
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.as_bytes().len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    rtk_broker::LogSource {
        origin: format!("https://{address}"),
        ca: env.ca.cert_der().to_vec(),
        addresses: vec![address.ip()],
    }
}

/// §18.1: the head a broker was configured with counts for an hour. One that starts later reads the
/// peer's log and trusts the peer from then on. Where it was not told where the log is, it does not
/// start, and what another key signed as the log it does not take.
async fn old_head_renewed(env: Env) {
    use rtk_types::HasOutcome;
    let ca = PeerCa::new();
    let other = Org::new(false);
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", other.id, "b.example").await;
    let options = || Start {
        trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
        ..Start::default()
    };
    let long_ago = rtk_types::Timestamp::from_millis(now().as_millis() - 2 * 3_600_000);
    let mut pin = b_site.as_peer(&ca);
    let log = pin.kt.get_mut(&other.id).unwrap();
    let current = log.checkpoint.clone();
    log.checkpoint = refresh_peer_note(&current, long_ago);
    let settings = |peer: Peer| rtk_broker::federation::FederationSettings {
        listen: a_site.address(),
        identity: a_site.cert.identity(),
        peers: vec![peer],
    };
    let refused = env
        .try_start_with(
            &a_site.stores,
            a_site.seed,
            options(),
            Some(settings(pin.clone())),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);

    let b = b_site
        .start(&env, vec![a_site.as_peer(&ca)], options())
        .await;
    let forged = rtk_kt::CheckpointNote::sign(current.head().clone(), &log_key(8)).unwrap();
    for (served, trusted) in [(forged, false), (current, true)] {
        let mut pin = pin.clone();
        let log = pin.kt.get_mut(&other.id).unwrap();
        // The fixture signs what it serves with the log's own key, so a forged log is one that the
        // configuration knows under another.
        if !trusted {
            log.log_key = log_key(8).public_key();
            log.checkpoint = served.clone();
        }
        log.source = Some(served_log(&env, served).await);
        let a = a_site.start(&env, vec![pin], options()).await;
        if trusted {
            wait_peered(&a, b_site.id()).await;
        } else {
            tokio::time::sleep(QUIET).await;
            assert!(!a.running.peered(b_site.id()));
        }
        a.stop().await;
    }
    b.stop().await;
}

/// §5, §18.1. One signed POST contains both the request the partner leaves
/// unanswered and a send at home. The latter must reach the sequencer now.
async fn silent_https(env: Env) {
    let f_org = Org::new(false);
    let (_, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(a.addr, &env.ca, &alice_id).await;
    let mut bob = Https::new(a.addr, &env.ca);
    bob.establish(&bob_id).await.unwrap();
    let home = create_space(&mut alice).await;
    add_members(&mut alice, home, 0, &[&bob_id]).await;
    let seen = tokio::sync::watch::Sender::new(0);
    let story = async {
        let requests = vec![
            Frame::wrap(1, &read(SpaceId::from_bytes(random16()))).unwrap(),
            Frame::wrap(2, &message(&bob_id, home, 1, &Spec::text(), b"still here")).unwrap(),
        ];
        let reply = bob
            .authed(
                "POST",
                "/v1/frames?live=1",
                rtk_codec::to_vec(&requests).unwrap(),
            )
            .await;
        assert_eq!(reply.status, 200);
        let mut answers: Vec<Frame> = rtk_codec::from_slice(&reply.body).unwrap();
        reaches(&seen, 1).await;
        while !answers
            .iter()
            .any(|frame| frame.corr == 2 && frame.is::<SendAccepted>())
        {
            answers = bob.poll(500).await;
        }
    };
    tokio::select! {
        result = tokio::time::timeout(PROMPT, story) => result.expect("the home send finished before the peer answered"),
        () = answer_no_request(&mut fake, home, &seen) => {}
    }
    alice.close().await;
    drop(fake);
    a.stop().await;
}

async fn admit_at_peer(
    alice: &mut Client,
    space: SpaceId,
    epoch: u64,
    members: &[&Identity],
    sequencer: rtk_proto::BrokerId,
    fake: &mut FakePeer,
) {
    let mut adding = commit(&alice.id, space, epoch, Generation(1), members, &[]);
    permit(&mut adding, members, space, sequencer);
    // Client::call advances the sender chain for the next group of admissions.
    let (reply, ()) = tokio::join!(alice.call(&adding), async {
        for _ in members {
            let question = tokio::time::timeout(WAIT, asked_about_an_addition(fake))
                .await
                .unwrap();
            let validation = vouched(&fake.key, question);
            fake.send(&validation).await;
        }
    });
    open_or_refusal::<SendAccepted>(&reply).unwrap();
}

/// A member's read of another member's journal goes on while the partner that keeps it takes longer
/// than a look-up may.
async fn slow_partner_journal(env: Env) {
    let f_org = Org::new(false);
    let (site, a, mut fake) = with_fake_peer(&env, &f_org, None).await;
    let mut alice = Client::connect(a.addr, &env.ca, &env.org.identity()).await;
    let about = f_org.identity();
    let space = create_space(&mut alice).await;
    let pending = f_org.identity();
    add_members(&mut alice, space, 0, &[&pending]).await;
    let incomplete = rtk_broker::wire::IdentityLogRead {
        principal: pending.principal,
        after: 0,
        authority: None,
        space: Some(space),
        org: Some(f_org.id),
    };
    let reply = tokio::time::timeout(Duration::from_secs(3), alice.call(&incomplete))
        .await
        .expect("a pending admission waited for the partner");
    assert_eq!(refused(&reply), Outcome::NotFound);
    admit_at_peer(&mut alice, space, 1, &[&about], site.id(), &mut fake).await;
    let read = rtk_broker::wire::IdentityLogRead {
        principal: about.principal,
        after: 0,
        authority: None,
        space: Some(space),
        org: Some(f_org.id),
    };
    let page = rtk_broker::wire::IdentityLog {
        entries: Vec::new(),
        through: 0,
        progress: None,
    };
    let answer = async {
        let id = tokio::time::timeout(WAIT, async {
            loop {
                let message = fake
                    .recv(WAIT)
                    .await
                    .expect("peer ended before journal read");
                if let PeerMessage::AdmittedJournalRead {
                    id,
                    admissions,
                    principal,
                    space: asked,
                    ..
                } = message
                {
                    assert_eq!((principal, asked), (about.principal, space));
                    assert_eq!(admissions.len(), 1);
                    let receipt = admissions[0].verify(&a.key).unwrap();
                    let validated = receipt
                        .validation
                        .verify(&fake.key.verifying_key())
                        .unwrap();
                    assert_eq!(validated.certificate, about.certificate);
                    break id;
                }
            }
        })
        .await
        .expect("sequencer never asked the partner");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let journal = PeerMessage::Journal {
            id,
            page: Some(Box::new(page.clone())),
            refused: None,
        };
        fake.send(&journal).await;
    };
    let began = std::time::Instant::now();
    let (reply, ()) = tokio::join!(
        async {
            let reply = alice.call(&read).await;
            (reply, began.elapsed())
        },
        answer
    );
    let (reply, took) = reply;
    let got = open_or_refusal::<rtk_broker::wire::IdentityLog>(&reply);
    assert_eq!(got.map_err(|e| (e, took)), Ok(page));
    alice.close().await;
    drop(fake);
    a.stop().await;
}
