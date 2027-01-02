//! Header-level enforcement (§6.4, §11.2, §12.9, §14.2): request ancestry and hop limits,
//! claims fencing stale holders and their journal writes, wake grants that never exceed the
//! request and are signed apart from it, broker-enforced consent filters, content-free push
//! pings, header-only enforcement, and the broker as the MLS delivery service. Every scenario
//! runs on SQLite and on PostgreSQL.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::*;
use rtk_broker::config::{Limits, Rate, RateLimits};
use rtk_broker::quorum::{QuorumState, QuorumTarget, QuorumWatch};
use rtk_broker::wire::{
    Accepted, AuthorityAck, BurnSubmit, ConsentFilterSubmit, PushPlatform, PushRegister,
    QuietHoursChoice, QuietHoursCurrent, QuietHoursRead, QuietHoursSubmit, SpaceCreate,
    SpaceCreated, WelcomeDeliver,
};
use rtk_broker::{RecordingPush, SpacePolicy};
use rtk_identity::MembershipLock;
use rtk_policy::Right;
use rtk_proto::{
    Audience, ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope,
    ConsentSubject, Deliver, ReceiptKind, SendAccepted, StateChange,
};
use rtk_types::{
    DeviceId, DurationMs, EffectClass, Generation, Kind, OpClass, Outcome, PrincipalId, QuietHours,
    RequestId, Seq, SpaceId, WakeLevel, WakeReason,
};
use rtk_wake::QuorumDecision;

on_both! {
    an_unreadable_expired_ingest_registration_is_reported => ingest_cleanup;
    a_reconciliation_must_match_the_evidence_at_append => reconcile_evidence;
    only_completed_external_content_deliveries_are_declassifications => exports;
    a_commit_yields_only_to_a_change_of_authority => overtaken_commit;
    a_change_of_authority_counts_by_what_its_sender_could_do_then => overtaken_by_former_editors;
    apns_uses_h2_and_rotating_credential_handles_for_content_free_pings => push_apns;
    requests_carry_authenticated_ancestry_within_the_hop_limit => ancestry;
    one_claim_generation_is_valid_and_stale_holders_are_fenced => claims;
    a_thread_subscription_at_submission_decides_wakes_and_who_can_claim => subscriptions;
    only_the_requester_can_cancel_between_workers => cancel_between_workers;
    operator_force_close_is_journaled_idempotent_and_fences_new_attempts => force_close_requests;
    floor_changes_are_authorized_and_no_ops_keep_the_generation => floor_changes;
    an_editor_of_named_roles_realigns_enforced_rights_and_nothing_else => realigned_rights;
    a_lapsed_or_given_up_claim_authorizes_no_attempt => lapsed_claims;
    each_of_two_people_with_one_device_number_works_under_the_own_claim => shared_number_claims;
    a_device_number_stays_with_its_first_holder_after_many_departures => shared_number_remembered;
    a_right_taken_away_or_a_cancellation_authorizes_no_attempt => curtailed_claims;
    same_lease_actors_share_the_last_wake_token => shared_wake_budget;
    wake_grants_never_exceed_the_request_and_are_signed_apart => wakes;
    a_wake_loop_stops_only_its_participants_and_only_until_it_is_quiet => wake_loop;
    an_interrupt_needs_its_own_right => interrupts;
    recipients_consent_filters_bound_wakes_and_dispatch => consent_filters;
    expired_consent_filters_leave_dispatch_to_endpoints => expired_consent;
    quiet_hours_hold_wakes_back_until_their_principal_clears_them => quiet_hours;
    a_broker_grants_by_what_another_one_was_told => another_broker;
    a_quorum_counts_distinct_members_and_keeps_its_decision => quorums;
    push_pings_are_content_free_and_rate_limited => push_pings;
    push_without_provider_credentials_is_capability_absent => push_absent;
    pings_reach_fcm_naming_only_the_broker => push_fcm;
    push_providers_come_from_the_configuration => push_configured;
    the_broker_enforces_header_claims_only => header_only;
    a_member_outside_the_audience_gets_the_header_alone => outside_audience;
    a_readmission_replaces_one_leaf_on_its_devices_request => readmission;
    a_device_that_asked_to_leave_is_taken_out_by_any_member => leaving;
    a_private_space_answers_an_outsider_as_none_and_readmissions_have_their_own_rate => hidden_space;
    the_broker_orders_commits_and_routes_welcomes => delivery_service;
    a_rotation_commit_moves_only_its_committers_own_key => key_rotation;
    a_closed_space_refuses_new_ingest_and_new_bindings => closed_ingest;
    host_terminated_events_wait_for_their_member_across_a_restart => host_ingest;
    a_webhook_secret_made_after_a_restore_is_not_the_one_the_restore_lost => restored_ingest;
}

fn right(name: &str) -> Right {
    Right::new(name).unwrap()
}

#[test]
fn original_policy_layout_remains_readable_and_byte_stable() {
    // The eleven-field layout at ca52d187, with empty role/ledger maps (§19 restore).
    let bytes: Vec<u8> = include_str!("fixtures/space-policy-ca52d187.hex")
        .trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let policy: SpacePolicy = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(policy.generation, Generation(1));
    assert_eq!(policy.max_hops, 8);
    assert_eq!(rtk_codec::to_vec(&policy).unwrap(), bytes);

    // What it does not say is what it always meant, and only something else is written.
    assert!(policy.webhooks && !policy.awaiting_card);
    let other = SpacePolicy {
        webhooks: false,
        awaiting_card: true,
        ..policy.clone()
    };
    let written = rtk_codec::to_vec(&other).unwrap();
    assert_eq!(
        rtk_codec::from_slice::<SpacePolicy>(&written).unwrap(),
        other
    );
    // Brokers wrote both fields for a day, whatever they said.
    let mut spelled = serde_json::to_value(&policy).unwrap();
    assert!(spelled.get("webhooks").is_none() && spelled.get("awaiting_card").is_none());
    spelled["webhooks"] = true.into();
    spelled["awaiting_card"] = false.into();
    assert_eq!(
        serde_json::from_value::<SpacePolicy>(spelled).unwrap(),
        policy
    );
}

/// A space created by `owner` with `policy` and `members` added at epoch 0 (so it is at epoch
/// 1), everyone subscribed and drained through the commit.
async fn space_with_policy(
    owner: &mut Client,
    policy: SpacePolicy,
    members: &mut [&mut Client],
) -> (SpaceId, u64) {
    let space = SpaceId::from_bytes(random16());
    let reply = owner
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<SpaceCreated>(&reply).unwrap();
    let ids: Vec<Identity> = members.iter().map(|client| client.id.clone()).collect();
    let refs: Vec<&Identity> = ids.iter().collect();
    let added = add_members(owner, space, 0, &refs).await;
    resume(owner, space, 0).await;
    items_through(owner, added, WAIT).await;
    for member in members.iter_mut() {
        resume(member, space, 0).await;
        items_through(member, added, WAIT).await;
    }
    (space, added)
}

/// A commit names the last position its committer had applied. A control after it refuses the commit
/// when its sender may change what the committer may do; one from a member that may only send does
/// not, whatever its header says, or that member could keep anybody from removing it.
async fn overtaken_commit(env: Env) {
    use rtk_broker::wire::CommitBasis;
    let broker = env.start(Start::default()).await;
    let ids = [env.org.identity(), env.org.identity(), env.org.identity()];
    let mut owner = Client::connect(broker.addr, &env.ca, &ids[0]).await;
    let mut mallory = Client::connect(broker.addr, &env.ca, &ids[1]).await;
    let mut editor = Client::connect(broker.addr, &env.ca, &ids[2]).await;
    let mut policy = SpacePolicy::new_private(ids[0].principal);
    let rights = ["send", "read", "role:create"].map(right);
    policy
        .roles
        .insert("editor".into(), rights.into_iter().collect());
    policy
        .assignments
        .insert(ids[2].principal, BTreeSet::from(["editor".to_owned()]));
    let members = &mut [&mut mallory, &mut editor];
    let (space, added) = space_with_policy(&mut owner, policy, members).await;
    let control = |id: &Identity, body: &[u8]| {
        let header = altered_header(id, space, &Spec::text(), body, |header| {
            header.kind = Kind::Control;
            header.op_class = OpClass::Control;
        });
        message_with(header, space, 1, body)
    };
    let removal = |after: u64, until| {
        let mut removal = commit(&ids[0], space, 1, Generation(1), &[], &[ids[1].device]);
        let after = Seq(after);
        removal.rests_on = Some(CommitBasis { after, until });
        removal
    };
    let position = |accepted: SendAccepted| accepted.annotation.statement.seq.0;

    let sent = control(&ids[2], b"a change");
    let change = open_or_refusal(&editor.call(&sent).await).unwrap();
    let change = position(change);
    for round in 0..3u8 {
        let sent = control(&ids[1], &[round]);
        open_or_refusal::<SendAccepted>(&mallory.call(&sent).await).unwrap();
    }
    let refusal = refused(&owner.call(&removal(added, None)).await);
    assert_eq!(refusal, Outcome::EpochStale);
    let over = Some(now());
    let refusal = refused(&owner.call(&removal(change, over)).await);
    assert_eq!(refusal, Outcome::EpochStale);
    let accepted = owner.call(&removal(change, None)).await;
    open_or_refusal::<SendAccepted>(&accepted).unwrap();
    for client in [owner, mallory, editor] {
        client.close().await;
    }
    broker.stop().await;
}

/// The editor's right is gone by the time a commit comes that its control overtook, and the space's
/// creator gave up administering it. What both sent still counts: they could change authority then.
async fn overtaken_by_former_editors(env: Env) {
    use rtk_broker::policy::Departure;
    use rtk_broker::wire::{CommitBasis, PolicyChange};
    let broker = env.start(Start::default()).await;
    let ids = [env.org.identity(), env.org.identity(), env.org.identity()];
    let mut owner = Client::connect(broker.addr, &env.ca, &ids[0]).await;
    let mut admin = Client::connect(broker.addr, &env.ca, &ids[1]).await;
    let mut editor = Client::connect(broker.addr, &env.ca, &ids[2]).await;
    let mut policy = SpacePolicy::new_private(ids[0].principal);
    for (id, rights) in [
        (
            &ids[1],
            ["send", "read", "remove", "space:admin"].as_slice(),
        ),
        (&ids[2], ["send", "read", "role:edit"].as_slice()),
    ] {
        let name = id.principal.to_string();
        let rights = rights.iter().copied().map(right).collect();
        policy.roles.insert(name.clone(), rights);
        policy
            .assignments
            .insert(id.principal, BTreeSet::from([name]));
    }
    let members = &mut [&mut admin, &mut editor];
    let (space, added) = space_with_policy(&mut owner, policy.clone(), members).await;
    let control = |id: &Identity, generation, body: &[u8]| {
        let header = altered_header(id, space, &Spec::text(), body, |header| {
            header.kind = Kind::Control;
            header.op_class = OpClass::Control;
            header.policy_generation = generation;
        });
        message_with(header, space, 1, body)
    };
    let removal = |after: u64, generation| {
        let mut removal = commit(&ids[1], space, 1, generation, &[], &[ids[2].device]);
        let (after, until) = (Seq(after), None);
        removal.rests_on = Some(CommitBasis { after, until });
        removal
    };
    let position = |accepted: SendAccepted| accepted.annotation.statement.seq.0;

    let sent = control(&ids[2], Generation(1), b"a tightening");
    let edit = position(open_or_refusal(&editor.call(&sent).await).unwrap());
    let gone = |name: &str| Departure {
        withheld: BTreeSet::from([right(name)]),
        ..Default::default()
    };
    let mut next = policy.with_departures(&std::collections::BTreeMap::from([
        (ids[0].principal, gone("space:admin")),
        (ids[2].principal, gone("role:edit")),
    ]));
    next.generation = Generation(2);
    let change = PolicyChange {
        space,
        policy: next,
    };
    open_or_refusal::<AuthorityAck>(&admin.call(&change).await).unwrap();
    let refusal = refused(&admin.call(&removal(added, Generation(2))).await);
    assert_eq!(refusal, Outcome::EpochStale);
    let sent = control(&ids[0], Generation(2), b"a snapshot");
    let snapshot = position(open_or_refusal(&owner.call(&sent).await).unwrap());
    let refusal = refused(&admin.call(&removal(edit, Generation(2))).await);
    assert_eq!(refusal, Outcome::EpochStale);
    // What the former editor sends now holds up its removal no longer.
    let sent = control(&ids[2], Generation(2), b"and again");
    open_or_refusal::<SendAccepted>(&editor.call(&sent).await).unwrap();
    let accepted = admin.call(&removal(snapshot, Generation(2))).await;
    open_or_refusal::<SendAccepted>(&accepted).unwrap();
    for client in [owner, admin, editor] {
        client.close().await;
    }
    broker.stop().await;
}

/// A policy whose `reader` role may send and read but neither root requests nor wake.
fn with_reader(owner: PrincipalId, reader: PrincipalId) -> SpacePolicy {
    let mut policy = SpacePolicy::new_private(owner);
    policy.roles.insert(
        "reader".into(),
        ["send", "read", "claim"].map(right).into_iter().collect(),
    );
    policy
        .assignments
        .insert(reader, BTreeSet::from(["reader".to_owned()]));
    policy
}

async fn floor_changes(env: Env) {
    use rtk_broker::floor::{FloorAction, FloorChange, FloorStatus};
    let start = now();
    let clock = Arc::new(rtk_env::ManualClock::new(start));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, _) = space_with_policy(
        &mut owner,
        SpacePolicy::new_private(owner_id.principal),
        &mut [&mut member],
    )
    .await;
    assert_eq!(
        refused(
            &member
                .call(&FloorChange {
                    space,
                    action: FloorAction::Enable
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    let enabled = open_or_refusal::<FloorStatus>(
        &owner
            .call(&FloorChange {
                space,
                action: FloorAction::Enable,
            })
            .await,
    )
    .unwrap();
    let again = open_or_refusal::<FloorStatus>(
        &owner
            .call(&FloorChange {
                space,
                action: FloorAction::Enable,
            })
            .await,
    )
    .unwrap();
    assert_eq!(again, enabled);
    let requested = open_or_refusal::<FloorStatus>(
        &member
            .call(&FloorChange {
                space,
                action: FloorAction::Request,
            })
            .await,
    )
    .unwrap();
    let again = open_or_refusal::<FloorStatus>(
        &member
            .call(&FloorChange {
                space,
                action: FloorAction::Request,
            })
            .await,
    )
    .unwrap();
    assert_eq!(again, requested);
    let action = FloorAction::Grant {
        holder: member_id.principal,
        deadline: now().saturating_add(DurationMs::from_mins(5)),
    };
    assert_eq!(
        refused(
            &member
                .call(&FloorChange {
                    space,
                    action: action.clone()
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    let granted = open_or_refusal::<FloorStatus>(
        &owner
            .call(&FloorChange {
                space,
                action: action.clone(),
            })
            .await,
    )
    .unwrap();
    assert_eq!(
        refused(&owner.call(&FloorChange { space, action }).await),
        Outcome::PolicyDenied
    );
    let yielded = open_or_refusal::<FloorStatus>(
        &member
            .call(&FloorChange {
                space,
                action: FloorAction::Yield,
            })
            .await,
    )
    .unwrap();
    assert!(yielded.generation > granted.generation);
    assert_eq!(
        yielded.floor.unwrap().state(),
        rtk_delivery::FloorState::Yielded
    );
    // A floor participant still cannot change administrator-owned policy fields.
    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.generation = yielded.generation.next().unwrap();
    policy.max_hops = 1;
    assert_eq!(
        refused(
            &member
                .call(&rtk_broker::wire::PolicyChange { space, policy })
                .await
        ),
        Outcome::PolicyDenied
    );
    let ask = FloorChange {
        space,
        action: FloorAction::Request,
    };
    let requested = open_or_refusal::<FloorStatus>(&member.call(&ask).await).unwrap();
    assert_eq!(
        requested.floor.unwrap().state(),
        rtk_delivery::FloorState::Requested
    );
    let duration = DurationMs::from_secs(20);
    let grant = FloorChange {
        space,
        action: FloorAction::Grant {
            holder: member_id.principal,
            deadline: start.saturating_add(duration),
        },
    };
    let granted = open_or_refusal::<FloorStatus>(&owner.call(&grant).await).unwrap();
    clock.advance(duration);
    let expired = open_or_refusal::<FloorStatus>(
        &owner
            .call(&FloorChange {
                space,
                action: FloorAction::Enable,
            })
            .await,
    )
    .unwrap();
    assert_eq!(expired.generation, granted.generation);
    assert_eq!(
        expired.floor.unwrap().state(),
        rtk_delivery::FloorState::RevokedOnTimeout
    );
    owner.close().await;
    member.close().await;
    broker.stop().await;
}

/// Named roles are sealed; their effect on the rights the broker enforces is published as one
/// role per member (§11.3, §12.2). An editor of named roles may do that and change nothing else;
/// a wake the departure adds is granted from the next send on, a right it withholds is refused,
/// and rules addressed to a role still see the roles the members were assigned.
async fn realigned_rights(env: Env) {
    use rtk_broker::policy::Departure;
    use rtk_broker::wire::{AuthorityAck, PolicyChange};
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let editor_id = env.org.identity();
    let subject_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut editor = Client::connect(broker.addr, &env.ca, &editor_id).await;
    let mut subject = Client::connect(broker.addr, &env.ca, &subject_id).await;
    let mut initial = SpacePolicy::new_private(owner_id.principal);
    let mut edits = initial.rights_of(editor_id.principal);
    edits.extend(["role:edit", "wake:urgent"].map(right));
    initial.roles.insert("editor".into(), edits);
    initial.assignments.insert(
        editor_id.principal,
        BTreeSet::from(["editor".to_owned(), "member".to_owned()]),
    );
    let assigned = initial.roles_of(subject_id.principal);
    let (space, _) = space_with_policy(
        &mut owner,
        initial.clone(),
        &mut [&mut editor, &mut subject],
    )
    .await;
    let read = rtk_broker::retention_policy::Read { space };
    let outsider_id = env.org.identity();
    let mut outsider = Client::connect(broker.addr, &env.ca, &outsider_id).await;
    assert_eq!(refused(&outsider.call(&read).await), Outcome::NotFound);
    outsider.close().await;

    let urgent = || Spec::text().wake(WakeLevel::Urgent, [owner_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut subject, space, &urgent(), b"before").await).unwrap();
    assert!(accepted.wake.is_some(), "a member's ceiling is normal");

    let next = |held: &SpacePolicy, departure: Departure| {
        let mut policy = held.with_departures(&std::collections::BTreeMap::from([(
            subject_id.principal,
            departure,
        )]));
        policy.generation = held.generation.next().unwrap();
        policy
    };
    let raised = next(
        &initial,
        Departure {
            conferred: [right("wake:urgent")].into(),
            ..Default::default()
        },
    );
    let change = |policy: &SpacePolicy| PolicyChange {
        space,
        policy: policy.clone(),
    };
    assert_eq!(
        refused(&subject.call(&change(&raised)).await),
        Outcome::PolicyDenied,
        "a plain member realigns nothing"
    );
    let mut wider = raised.clone();
    wider.max_hops = 1;
    let mut assigning = raised.clone();
    assigning
        .assignments
        .insert(editor_id.principal, BTreeSet::from(["owner".to_owned()]));
    // It neither passes on what it does not hold nor takes away the assigned right to send.
    let beyond = next(
        &initial,
        Departure {
            conferred: [right("space:admin")].into(),
            ..Default::default()
        },
    );
    let withholding = |held: &SpacePolicy| {
        next(
            held,
            Departure {
                withheld: [right("send")].into(),
                ..Default::default()
            },
        )
    };
    for overreach in [wider, assigning, beyond, withholding(&initial)] {
        assert_eq!(
            refused(&editor.call(&change(&overreach)).await),
            Outcome::PolicyDenied
        );
    }
    open_or_refusal::<AuthorityAck>(&editor.call(&change(&raised)).await).unwrap();
    assert_eq!(raised.roles_of(subject_id.principal), assigned);
    let mut spec = urgent();
    spec.policy_generation = raised.generation;
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut subject, space, &spec, b"after").await).unwrap();
    assert_eq!(accepted.wake, None, "granted as asked");

    // A role editor can lower even the default wake ceiling without silencing the sender.
    let quiet = next(
        &raised,
        Departure {
            withheld: [right("wake:normal")].into(),
            ..Default::default()
        },
    );
    open_or_refusal::<AuthorityAck>(&editor.call(&change(&quiet)).await).unwrap();
    let observed: rtk_broker::retention_policy::Current =
        open_or_refusal(&subject.call(&read).await).unwrap();
    assert_eq!(observed.space, space);
    assert_eq!(observed.policy, quiet);
    let mut spec = urgent();
    spec.policy_generation = quiet.generation;
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut subject, space, &spec, b"quiet").await).unwrap();
    assert_eq!(
        accepted.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-denied: no-right")
    );
    assert_eq!(accepted.annotation.statement.wake_granted, WakeLevel::None);

    // The next alignment replaces the last one whole. An administrator publishes any.
    let muted = withholding(&quiet);
    open_or_refusal::<AuthorityAck>(&owner.call(&change(&muted)).await).unwrap();
    let mut spec = Spec::text();
    spec.policy_generation = muted.generation;
    assert_eq!(
        refused(&send(&mut subject, space, &spec, b"muted").await),
        Outcome::PolicyDenied
    );
    // Without a departure nothing of it is left.
    let mut cleared = muted.with_departures(&Default::default());
    cleared.generation = initial.generation;
    assert_eq!(cleared, initial);

    // The editor may restore a withheld wake only up to its own deadline.
    // Even a valid extension cannot erase a future limit (§11.3, §12.2).
    let deadline = now().saturating_add(DurationMs::from_mins(10));
    let mut limited = quiet.clone();
    limited.generation = muted.generation.next().unwrap();
    limited.expires.insert(
        editor_id.principal,
        [(right("wake:normal"), deadline)].into(),
    );
    let mut cap = rtk_broker::policy::WakeLimits::default();
    cap.direct.maximum = Some(1);
    limited.wake_limits.insert(
        subject_id.principal,
        [(now().saturating_add(DurationMs::from_mins(1)), cap)].into(),
    );
    open_or_refusal::<AuthorityAck>(&owner.call(&change(&limited)).await).unwrap();
    let mut restored = next(&limited, Departure::default());
    restored.expires = limited.expires;
    restored.wake_limits = limited.wake_limits;
    assert_eq!(
        refused(&editor.call(&change(&restored)).await),
        Outcome::PolicyDenied
    );
    restored.expires.insert(
        subject_id.principal,
        [(
            right("wake:normal"),
            now().saturating_add(DurationMs::from_mins(5)),
        )]
        .into(),
    );
    open_or_refusal::<AuthorityAck>(&editor.call(&change(&restored)).await).unwrap();
    restored.generation = restored.generation.next().unwrap();
    let mut permanent = restored.clone();
    permanent.expires.remove(&subject_id.principal);
    assert_eq!(
        refused(&editor.call(&change(&permanent)).await),
        Outcome::PolicyDenied
    );
    restored.expires.insert(
        subject_id.principal,
        [(right("wake:normal"), deadline)].into(),
    );
    let mut uncapped = restored.clone();
    uncapped.wake_limits.clear();
    assert_eq!(
        refused(&editor.call(&change(&uncapped)).await),
        Outcome::PolicyDenied
    );
    open_or_refusal::<AuthorityAck>(&editor.call(&change(&restored)).await).unwrap();
    for client in [owner, editor, subject] {
        client.close().await;
    }
    broker.stop().await;
}

async fn subscriptions(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let worker_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut worker = Client::connect(broker.addr, &env.ca, &worker_id).await;
    let sibling_id = env.org.device_of(worker_id.principal);
    let mut sibling = Client::connect(broker.addr, &env.ca, &sibling_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut worker, &mut sibling]).await;
    sibling.close().await;
    let subscription = |follow| Spec {
        kind: Kind::Control,
        claim: Some((StateChange::Subscription(follow), Generation(0))),
        ..Spec::text()
    };
    open_or_refusal::<SendAccepted>(
        &send(&mut worker, space, &subscription(false), b"leave").await,
    )
    .unwrap();
    let queued = async |accepted: &SendAccepted| {
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id=$1 AND seq=$2 AND recipient=$3",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap()),
                SqlParam::Bytes(sibling_id.device.as_bytes().to_vec()),
            ],
        )
        .await
    };
    let own: SendAccepted =
        open_or_refusal(&send(&mut worker, space, &Spec::text(), b"mine").await).unwrap();
    assert_eq!(queued(&own).await, 1);
    let earlier = Spec::request(EffectClass::E3).wake(WakeLevel::Normal, [worker_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &earlier, b"work").await).unwrap();
    assert_eq!(queued(&accepted).await, 0);
    assert_eq!(
        accepted.wake,
        Some(Outcome::WakeDenied {
            reason: Some(WakeReason::RecipientPolicy)
        })
    );
    // Explicit expansion still reaches the worker.
    let direct = Spec {
        audience: Audience::Principals([worker_id.principal].into()),
        ..Spec::text().wake(WakeLevel::Normal, [worker_id.principal])
    };
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &direct, b"direct").await).unwrap();
    assert_eq!(accepted.wake, None);
    open_or_refusal::<SendAccepted>(
        &send(&mut worker, space, &subscription(true), b"return").await,
    )
    .unwrap();
    // Rejoining never expands an earlier request's pool.
    let claim = |request| Spec::claim(request, StateChange::Claim, Generation(1));
    assert_eq!(
        refused(&send(&mut worker, space, &claim(earlier.request), b"old").await),
        Outcome::PolicyDenied
    );
    let later = Spec::request(EffectClass::E3);
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &later, b"new").await).unwrap();
    open_or_refusal::<SendAccepted>(
        &send(&mut worker, space, &claim(later.request), b"mine").await,
    )
    .unwrap();
    worker.close().await;
    owner.close().await;
    broker.stop().await;
}

async fn send(client: &mut Client, space: SpaceId, spec: &Spec, body: &[u8]) -> rtk_proto::Frame {
    let message = message(&client.id, space, 1, spec, body);
    client.call(&message).await
}

/// Every request names its parent and a hop count one above it; a root request needs
/// `request:root` (T-ANC-2); a wrong hop count, an unknown (for example cross-broker) parent,
/// a reused request ID and a chain past the space's hop limit are refused (T-ANC-1, T-ANC-3).
async fn ancestry(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let reader_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &reader_id).await;
    let mut policy = with_reader(owner_id.principal, reader_id.principal);
    policy.max_hops = 2;
    let (space, _) = space_with_policy(&mut owner, policy, &mut [&mut reader]).await;

    let root = Spec::request(EffectClass::E1);
    assert_eq!(
        refused(&send(&mut reader, space, &root, b"root").await),
        Outcome::PolicyDenied,
        "a root request needs request:root"
    );
    let reply = send(&mut owner, space, &root, b"root").await;
    open_or_refusal::<SendAccepted>(&reply).unwrap();
    let root_header = header(&owner_id, space, &root, b"root").statement;

    let mut child = Spec::request(EffectClass::E1);
    child.parent = Some((root.request, root_header.ancestry_digest, 0));
    let reply = send(&mut reader, space, &child, b"child").await;
    open_or_refusal::<SendAccepted>(&reply).expect("a child needs no root right");
    let child_header = header(&reader_id, space, &child, b"child").statement;

    let mut skipping = Spec::request(EffectClass::E1);
    skipping.parent = Some((root.request, root_header.ancestry_digest, 0));
    let wrong = altered_header(&reader_id, space, &skipping, b"skip", |h| h.hop_count = 3);
    let reply = reader.call(&message_with(wrong, space, 1, b"skip")).await;
    assert_eq!(
        refused(&reply),
        Outcome::PolicyDenied,
        "hop count must be parent + 1"
    );

    let mut orphan = Spec::request(EffectClass::E1);
    let elsewhere = rtk_types::RequestId::from_bytes(random16());
    orphan.parent = Some((
        elsewhere,
        rtk_proto::AncestryDigest::root(&SpaceId::from_bytes(random16()), &elsewhere),
        0,
    ));
    assert_eq!(
        refused(&send(&mut reader, space, &orphan, b"orphan").await),
        Outcome::PolicyDenied,
        "a parent this broker has no record of (another broker's) is refused"
    );

    let mut reuse = Spec::request(EffectClass::E1);
    reuse.request = root.request;
    assert_eq!(
        refused(&send(&mut owner, space, &reuse, b"again").await),
        Outcome::PolicyDenied,
        "a request ID names one request"
    );

    let mut grandchild = Spec::request(EffectClass::E1);
    grandchild.parent = Some((child.request, child_header.ancestry_digest, 1));
    let reply = send(&mut reader, space, &grandchild, b"grandchild").await;
    let accepted = open_or_refusal::<SendAccepted>(&reply).expect("hop 2 is within the limit");
    assert_eq!(accepted.annotation.statement.request_hop_limit, Some(2));
    let grandchild_header = header(&reader_id, space, &grandchild, b"grandchild").statement;
    let mut too_deep = Spec::request(EffectClass::E1);
    too_deep.parent = Some((grandchild.request, grandchild_header.ancestry_digest, 2));
    assert_eq!(
        refused(&send(&mut reader, space, &too_deep, b"deep").await),
        Outcome::PolicyDenied,
        "past the hop limit"
    );

    owner.close().await;
    reader.close().await;
    broker.stop().await;
}

async fn cancel_between_workers(env: Env) {
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut first = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut second = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut first, &mut second]).await;
    let request = Spec::request(EffectClass::E3);
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &request, b"work").await).unwrap();
    for change in [StateChange::Claim, StateChange::Decline] {
        let spec = Spec::claim(request.request, change, Generation(1));
        open_or_refusal::<SendAccepted>(&send(&mut first, space, &spec, b"work").await).unwrap();
    }

    let mut cancel = Spec::claim(request.request, StateChange::Cancel, Generation(0));
    cancel.kind = Kind::Control;
    assert_eq!(
        refused(&send(&mut second, space, &cancel, b"stop").await),
        Outcome::Fenced
    );
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &cancel, b"stop").await).unwrap();
    let takeover = Spec::claim(request.request, StateChange::Claim, Generation(2));
    assert_eq!(
        refused(&send(&mut second, space, &takeover, b"mine").await),
        Outcome::Fenced
    );

    owner.close().await;
    first.close().await;
    second.close().await;
    broker.stop().await;
}

/// Two workers race to claim one request: exactly one claim generation is valid (T-ANY-1).
/// When the winner's lease lapses the other takes the request at the next generation, and the
/// stale holder's renewal and attempt-journal writes are refused `fenced` (§10.4, §14.2); a
/// closed request cannot be claimed again.
async fn claims(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut first = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut second = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut first, &mut second]).await;
    let request = Spec::request(EffectClass::E3);
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &request, b"work").await).unwrap();
    let claim =
        |generation| Spec::claim(request.request, StateChange::Claim, Generation(generation));

    let (claim_a, claim_b) = (claim(1), claim(1));
    let (a, b) = tokio::join!(
        send(&mut first, space, &claim_a, b"mine"),
        send(&mut second, space, &claim_b, b"mine")
    );
    let winners = [&a, &b]
        .iter()
        .filter(|reply| reply.open::<SendAccepted>().is_ok())
        .count();
    assert_eq!(winners, 1, "exactly one claim generation is valid");
    let loser = if a.open::<SendAccepted>().is_ok() {
        &b
    } else {
        &a
    };
    assert_eq!(refused(loser), Outcome::Fenced);
    let (holder, other) = if a.open::<SendAccepted>().is_ok() {
        (&mut first, &mut second)
    } else {
        (&mut second, &mut first)
    };
    let holder_id = holder.id.clone();
    let other_id = other.id.clone();
    // A report can leave the lease unchanged. It still needs the live holder
    // and generation, including after another worker has taken over.
    let report = |id: &Identity, generation| {
        let spec = Spec {
            request: request.request,
            kind: Kind::Progress,
            ..Spec::text()
        };
        let header = altered_header(id, space, &spec, b"partial", |h| {
            h.claim_generation = Generation(generation)
        });
        message_with(header, space, 1, b"partial")
    };
    assert_eq!(
        refused(&other.call(&report(&other_id, 1)).await),
        Outcome::Fenced
    );
    assert_eq!(
        refused(&holder.call(&report(&holder_id, 2)).await),
        Outcome::Fenced
    );
    open_or_refusal::<SendAccepted>(&holder.call(&report(&holder_id, 1)).await).unwrap();
    let reply = holder
        .call(&attempt(
            &holder_id,
            space,
            request.request,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    open_or_refusal::<rtk_proto::AttemptAck>(&reply).unwrap();

    clock.advance(DurationMs::from_millis(
        Limits::default().claim_lease_ms + 1,
    ));
    let reply = send(other, space, &claim(2), b"lease lapsed").await;
    open_or_refusal::<SendAccepted>(&reply).expect("taken at the next generation");
    assert_eq!(
        refused(&holder.call(&report(&holder_id, 1)).await),
        Outcome::Fenced
    );
    let renew = Spec::claim(request.request, StateChange::Renew, Generation(1));
    assert_eq!(
        refused(&send(holder, space, &renew, b"renew").await),
        Outcome::Fenced
    );
    let reply = holder
        .call(&attempt(
            &holder_id,
            space,
            request.request,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::Fenced,
        "the stale holder gets no acknowledgment"
    );
    let reply = other
        .call(&attempt(
            &other_id,
            space,
            request.request,
            Generation(2),
            EffectClass::E3,
        ))
        .await;
    open_or_refusal::<rtk_proto::AttemptAck>(&reply).unwrap();

    // SDK results carry a fresh message request ID and close their parent work request.
    let mut done = Spec::claim(request.request, StateChange::Complete, Generation(2));
    done.kind = rtk_types::Kind::Result;
    done.request = rtk_types::RequestId::from_bytes(random16());
    done.parent = Some((
        request.request,
        rtk_proto::AncestryDigest::root(&space, &request.request),
        0,
    ));
    open_or_refusal::<SendAccepted>(&send(other, space, &done, b"done").await).unwrap();
    assert_eq!(
        refused(&send(holder, space, &claim(3), b"again").await),
        Outcome::Fenced,
        "a closed request is not claimable"
    );

    owner.close().await;
    first.close().await;
    second.close().await;
    broker.stop().await;
}

/// Another person who enrolled a device under the number that `first` has.
fn second_holder(env: &Env, first: &Identity) -> Identity {
    let mut second = env.org.identity();
    second.device = first.device;
    second.certificate = env.org.enrolled(
        second.principal,
        second.device,
        &second.key,
        second.certificate.statement.client_class,
    );
    second
}

/// §14.2. A claim belongs to a person's device. An attempt names the bare number, so the claim has to
/// fence the other holder of it and nobody else.
async fn shared_number_claims(env: Env) {
    let broker = env.start(Start::default()).await;
    let first_id = env.org.identity();
    let second_id = second_holder(&env, &first_id);
    let mut first = Client::connect(broker.addr, &env.ca, &first_id).await;
    let mut second = Client::connect(broker.addr, &env.ca, &second_id).await;
    let (space, _) = space_with(&mut first, &mut [&mut second]).await;

    // The fixture remembers one chain for a number. Each of the two has its own.
    let of_first = sender_head(space, &first_id);
    rewind_sender(space, &second_id, None);
    let theirs = request_and_claim(&mut second, space, EffectClass::E3).await;
    let foreign = attempt(&first_id, space, theirs, Generation(1), EffectClass::E3);
    assert_eq!(
        open_or_refusal::<rtk_proto::AttemptAck>(&first.call(&foreign).await).err(),
        Some(Outcome::Fenced),
        "the first holder has no part in the second one's claim"
    );
    let own = attempt(&second_id, space, theirs, Generation(1), EffectClass::E3);
    open_or_refusal::<rtk_proto::AttemptAck>(&second.call(&own).await)
        .expect("the second holder's own claim");

    let of_second = sender_head(space, &second_id);
    rewind_sender(space, &first_id, of_first);
    let mine = request_and_claim(&mut first, space, EffectClass::E3).await;
    let foreign = attempt(&second_id, space, mine, Generation(1), EffectClass::E3);
    assert_eq!(
        open_or_refusal::<rtk_proto::AttemptAck>(&second.call(&foreign).await).err(),
        Some(Outcome::Fenced)
    );
    let own = attempt(&first_id, space, mine, Generation(1), EffectClass::E3);
    open_or_refusal::<rtk_proto::AttemptAck>(&first.call(&own).await).unwrap();

    // Nor can one of the two close what the other holds, or give it up for them.
    for change in [StateChange::Decline, StateChange::Complete] {
        let held = request_and_claim(&mut first, space, EffectClass::E3).await;
        let end = Spec::claim(held, change, Generation(1));
        let of_holder = sender_head(space, &first_id);
        rewind_sender(space, &second_id, of_second);
        let foreign = send(&mut second, space, &end, b"not mine").await;
        assert_eq!(refused(&foreign), Outcome::Fenced);
        rewind_sender(space, &first_id, of_holder);
        let own = attempt(&first_id, space, held, Generation(1), EffectClass::E3);
        open_or_refusal::<rtk_proto::AttemptAck>(&first.call(&own).await)
            .expect("the claim is still the first holder's");
        let ended = send(&mut first, space, &end, b"mine").await;
        open_or_refusal::<SendAccepted>(&ended).unwrap();
    }
    broker.stop().await;
}

/// §4.1. The devices of the members never forget who had a number first. The server must file the
/// second holder where they do, also when its roster has no more room for the first one's departure.
async fn shared_number_remembered(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let first = env.org.identity();
    let second = second_holder(&env, &first);
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let space = create_space(&mut owner).await;
    let epoch = std::cell::Cell::new(0);
    let change = async |owner: &mut Client, adds: &[&Identity], removes: &[DeviceId]| {
        let change = commit(&owner_id, space, epoch.get(), Generation(1), adds, removes);
        let done = open_or_refusal::<SendAccepted>(&owner.call(&change).await);
        epoch.set(epoch.get() + u64::from(done.is_ok()));
        done
    };
    change(&mut owner, &[&first], &[]).await.unwrap();
    change(&mut owner, &[], &[first.device]).await.unwrap();
    // More than the roster keeps departures of.
    for _ in 0..9 {
        let passing: Vec<_> = (0..32).map(|_| env.org.identity()).collect();
        let adds: Vec<_> = passing.iter().collect();
        let removes: Vec<_> = passing.iter().map(|id| id.device).collect();
        change(&mut owner, &adds, &[]).await.unwrap();
        change(&mut owner, &[], &removes).await.unwrap();
    }
    change(&mut owner, &[&second], &[]).await.unwrap();

    let slot = rtk_broker::wire::qualified_device(second.principal, second.device);
    assert!(
        change(&mut owner, &[], &[second.device]).await.is_err(),
        "the bare number is still the first holder's"
    );
    change(&mut owner, &[], &[slot]).await.unwrap();
    // The first holder comes back under the number.
    change(&mut owner, &[&first], &[]).await.unwrap();
    change(&mut owner, &[], &[first.device]).await.unwrap();
    broker.stop().await;
}

/// An attempt is acknowledged only under a live claim (§10.3, §14.2), even when nobody else has
/// claimed the request: once the holder's lease has lapsed, after the holder declined, and after
/// it completed the request, a new attempt at its generation is refused `fenced`. These are the
/// claim's refusals, not the storage fence's: the space keeps its sequencer generation.
async fn lapsed_claims(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let worker_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut worker = Client::connect(broker.addr, &env.ca, &worker_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut worker]).await;
    let generation_of = |reply: &rtk_proto::Frame| {
        open_or_refusal::<SendAccepted>(reply)
            .unwrap()
            .annotation
            .statement
            .generation
    };
    let before = generation_of(&send(&mut owner, space, &Spec::text(), b"before").await);
    let attempt_at = |request| attempt(&worker_id, space, request, Generation(1), EffectClass::E3);

    let lapsing = request_and_claim(&mut worker, space, EffectClass::E3).await;
    let reply = worker.call(&attempt_at(lapsing)).await;
    open_or_refusal::<rtk_proto::AttemptAck>(&reply).expect("under a live claim");
    clock.advance(DurationMs::from_millis(
        Limits::default().claim_lease_ms + 1,
    ));
    let reply = worker.call(&attempt_at(lapsing)).await;
    assert_eq!(
        refused(&reply),
        Outcome::Fenced,
        "the lease lapsed with no successor: no new attempt"
    );

    let declined = request_and_claim(&mut worker, space, EffectClass::E3).await;
    let decline = Spec::claim(declined, StateChange::Decline, Generation(1));
    open_or_refusal::<SendAccepted>(&send(&mut worker, space, &decline, b"no").await).unwrap();
    let reply = worker.call(&attempt_at(declined)).await;
    assert_eq!(
        refused(&reply),
        Outcome::Fenced,
        "a declined claim is given up"
    );

    let completed = request_and_claim(&mut worker, space, EffectClass::E3).await;
    let done = Spec::claim(completed, StateChange::Complete, Generation(1));
    open_or_refusal::<SendAccepted>(&send(&mut worker, space, &done, b"done").await).unwrap();
    let reply = worker.call(&attempt_at(completed)).await;
    assert_eq!(
        refused(&reply),
        Outcome::Fenced,
        "a completed request is closed"
    );

    let after = generation_of(&send(&mut owner, space, &Spec::text(), b"after").await);
    assert_eq!(after, before, "the space kept its sequencer");
    owner.close().await;
    worker.close().await;
    broker.stop().await;
}

/// §12.1, §12.2: a claim's holder is judged again at each renewal and each attempt, by the broker and
/// whatever program the holder runs. A role change that takes `claim` away reaches the claim it
/// already has, and a cancellation the holder has not read yet stops its next attempt (§14.4).
async fn curtailed_claims(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let worker_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut worker = Client::connect(broker.addr, &env.ca, &worker_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut worker]).await;
    let attempt_at = |request| attempt(&worker_id, space, request, Generation(1), EffectClass::E3);

    let request = Spec::request(EffectClass::E3);
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &request, b"work").await).unwrap();
    let claim = Spec::claim(request.request, StateChange::Claim, Generation(1));
    open_or_refusal::<SendAccepted>(&send(&mut worker, space, &claim, b"mine").await).unwrap();
    let cancel = Spec::claim(request.request, StateChange::Cancel, Generation(0));
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &cancel, b"stop").await).unwrap();
    assert_eq!(
        refused(&worker.call(&attempt_at(request.request)).await),
        Outcome::Fenced,
        "nothing new begins after the cancellation"
    );

    let held = request_and_claim(&mut worker, space, EffectClass::E3).await;
    let first = attempt_at(held);
    open_or_refusal::<rtk_proto::AttemptAck>(&worker.call(&first).await).unwrap();
    let mut policy = rtk_broker::policy::SpacePolicy::new_private(owner_id.principal);
    policy.generation = Generation(2);
    policy
        .roles
        .get_mut("member")
        .unwrap()
        .retain(|right| right.as_str() != "claim");
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(
        &owner
            .call(&rtk_broker::wire::PolicyChange { space, policy })
            .await,
    )
    .unwrap();
    assert_eq!(
        refused(&worker.call(&attempt_at(held)).await),
        Outcome::PolicyDenied,
        "the claim is live, and its holder may no longer claim"
    );
    let renew = Spec {
        policy_generation: Generation(2),
        ..Spec::claim(held, StateChange::Renew, Generation(1))
    };
    assert_eq!(
        refused(&send(&mut worker, space, &renew, b"longer").await),
        Outcome::PolicyDenied
    );
    let progress = Spec {
        request: held,
        kind: Kind::Progress,
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let header = altered_header(&worker_id, space, &progress, b"partial", |h| {
        h.claim_generation = Generation(1)
    });
    let report = message_with(header, space, 1, b"partial");
    assert_eq!(
        refused(&worker.call(&report).await),
        Outcome::PolicyDenied,
        "reporting progress without renewing still needs the right to claim"
    );
    owner.close().await;
    worker.close().await;
    broker.stop().await;
}

fn wake_of(item: &Item) -> WakeLevel {
    item.annotation().statement.wake_granted
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_does_not_open_a_second_wake_window() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let start = Start {
        clock: Some(Arc::new(rtk_env::ManualClock::new(now()))),
        ..Start::default()
    };
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let broker = env.start(start.clone()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let wake = Spec::text().wake(WakeLevel::Urgent, [member_id.principal]);
    let first: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &wake, b"first").await).unwrap();
    assert_eq!(first.wake, None);
    member.close().await;
    owner.close().await;
    broker.stop().await;
    let broker = env.start(start).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let next = Spec::text().wake(WakeLevel::Urgent, [member_id.principal]);
    let second: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &next, b"second").await).unwrap();
    owner.close().await;
    broker.stop().await;
    assert!(second.annotation.statement.seq > first.annotation.statement.seq);
    assert!(
        second
            .annotation
            .statement
            .delivered_at
            .saturating_since(first.annotation.statement.delivered_at)
            < rtk_proto::WAKE_WINDOW
    );
    assert_eq!(
        second.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-downgraded: rate-limit")
    );
}

/// Wake grants (§11.2): the broker signs `wake_granted` in the annotation, apart from the
/// sender-signed `wake_requested`, never above it, from the sender's role rights; the sender's
/// receipt names every reduction (downgraded without the right, denied without any wake right,
/// coalesced within the recipient's window); the message is delivered either way.
async fn wakes(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let reader_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let extra = [rtk_types::capabilities::WAKE_JOIN.parse().unwrap()];
    let mut reader = Client::connect_offering(broker.addr, &env.ca, &reader_id, &extra).await;
    let policy = with_reader(owner_id.principal, reader_id.principal);
    let (space, _) = space_with_policy(&mut owner, policy, &mut [&mut member, &mut reader]).await;

    for kind in [Kind::Reaction, Kind::Progress] {
        let spec = Spec {
            kind,
            ..Spec::text()
        }
        .wake(WakeLevel::Normal, [member_id.principal]);
        assert_eq!(
            refused(&send(&mut owner, space, &spec, b"quiet").await),
            Outcome::HeaderMismatch
        );
    }
    let reaction = Spec {
        kind: Kind::Reaction,
        claim: Some((StateChange::Claim, Generation(1))),
        ..Spec::text()
    };
    assert_eq!(
        refused(&send(&mut owner, space, &reaction, b"no claim").await),
        Outcome::HeaderMismatch
    );
    let urgent = Spec::text().wake(WakeLevel::Urgent, [member_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &urgent, b"wake up").await).unwrap();
    assert_eq!(accepted.wake, None, "granted as asked");
    let got = items(&mut member, 1, WAIT).await;
    assert_eq!(wake_of(&got[0]), WakeLevel::Urgent);
    let Item::Message(deliver) = &got[0] else {
        panic!("a message")
    };
    assert_eq!(deliver.header.statement.wake_requested, WakeLevel::Urgent);
    got[0].annotation().verify(&broker.key).unwrap();

    let up = Spec::text().wake(WakeLevel::Urgent, [owner_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut member, space, &up, b"urgent?").await).unwrap();
    assert_eq!(
        accepted.wake,
        Some(Outcome::WakeDowngraded {
            reason: Some(WakeReason::NoRight)
        }),
        "a member's ceiling is normal"
    );
    assert_eq!(
        accepted.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-downgraded: no-right")
    );
    let at_owner = items_through(&mut owner, accepted.annotation.statement.seq.0, WAIT).await;
    assert_eq!(wake_of(at_owner.last().unwrap()), WakeLevel::Normal);

    let none = Spec::text().wake(WakeLevel::Normal, [owner_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut reader, space, &none, b"hello?").await).unwrap();
    assert_eq!(
        accepted.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-denied: no-right")
    );
    let at_owner = items_through(&mut owner, accepted.annotation.statement.seq.0, WAIT).await;
    assert_eq!(
        wake_of(at_owner.last().unwrap()),
        WakeLevel::None,
        "delivered without a wake"
    );

    // A burst of wakes at one recipient inside its window wakes it once.
    let mut outcomes = Vec::new();
    let mut last = 0;
    for i in 0..5u8 {
        let spec = Spec::text().wake(WakeLevel::Urgent, [reader_id.principal]);
        let accepted: SendAccepted =
            open_or_refusal(&send(&mut owner, space, &spec, &[i]).await).unwrap();
        assert_eq!(
            accepted.annotation.statement.wake_granted,
            WakeLevel::Urgent
        );
        outcomes.push(accepted.wake.clone());
        last = accepted.annotation.statement.seq.0;
    }
    assert_eq!(outcomes[0], None);
    for outcome in &outcomes[1..] {
        assert_eq!(
            outcome.as_ref().map(ToString::to_string).as_deref(),
            Some("wake-downgraded: rate-limit"),
            "coalesced"
        );
    }
    let first = items_through(&mut reader, last - 4, WAIT).await;
    assert_eq!(wake_of(first.last().unwrap()), WakeLevel::Urgent);
    for seq in last - 3..=last {
        let frame = reader.next(WAIT).await.unwrap();
        let joined: rtk_proto::JoinedDelivery = frame.open().unwrap();
        let proof = joined.join.verify(&broker.key).unwrap();
        assert_eq!(proof.message.seq.0, seq);
        assert_eq!(proof.recipient, reader_id.principal);
        assert_eq!(proof.level, WakeLevel::Urgent);
        assert_eq!(
            proof.message,
            joined.delivery.annotation.statement.message_ref()
        );
        assert_eq!(
            joined.delivery.annotation.statement.wake_granted,
            WakeLevel::None
        );
    }

    // Replay the same position with and without the optional capability.
    let read = rtk_proto::CursorRead {
        space,
        after: Seq(last - 1),
        max: 1,
    };
    let replay: rtk_proto::JoinedDelivery = reader.call(&read).await.open().unwrap();
    assert_eq!(
        replay.join.verify(&broker.key).unwrap().message.seq,
        Seq(last)
    );
    reader.close().await;
    // A resumed page goes through the held queue and its final permission
    // check. Neither that path nor an explicit cursor may change negotiation.
    let mut reader = Client::connect_offering(broker.addr, &env.ca, &reader_id, &extra).await;
    resume(&mut reader, space, last - 1).await;
    let page: rtk_proto::JoinedDelivery = reader.next(WAIT).await.unwrap().open().unwrap();
    assert_eq!(page, replay);
    reader.close().await;
    let mut reader = Client::connect(broker.addr, &env.ca, &reader_id).await;
    let legacy: rtk_proto::Deliver = reader.call(&read).await.open().unwrap();
    assert_eq!(legacy, replay.delivery);
    resume(&mut reader, space, last - 1).await;
    let page: rtk_proto::Deliver = reader.next(WAIT).await.unwrap().open().unwrap();
    assert_eq!(page, legacy);

    for client in [owner, member, reader] {
        client.close().await;
    }
    broker.stop().await;
}

/// Loop protection (§11.5): two members who keep waking each other are stopped, nobody else is, and
/// both may wake again once neither has tried the other for the detection window. An attempt
/// inside the window, also one made after a restart, keeps the loop stopped.
async fn wake_loop(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let start = Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let broker = env.start(start.clone()).await;
    let [owner_id, member_id, third_id, fourth_id] = [(); 4].map(|()| env.org.identity());
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut third = Client::connect(broker.addr, &env.ca, &third_id).await;
    let mut fourth = Client::connect(broker.addr, &env.ca, &fourth_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member, &mut third, &mut fourth]).await;
    let wake = async |from: &mut Client, to: PrincipalId| {
        // Past the window in which wakes join.
        clock.advance(DurationMs::from_secs(3));
        let spec = Spec::text().wake(WakeLevel::Normal, [to]);
        let accepted: SendAccepted =
            open_or_refusal(&send(from, space, &spec, b"your turn").await).unwrap();
        (
            accepted.annotation.statement.wake_granted,
            accepted.wake.as_ref().map(ToString::to_string),
        )
    };
    let granted = (WakeLevel::Normal, None);
    let stopped = (
        WakeLevel::None,
        Some("wake-downgraded: rate-limit".to_owned()),
    );

    for _ in 0..rtk_types::defaults::MAX_AUTO_REPLY_DEPTH {
        assert_eq!(wake(&mut owner, member_id.principal).await, granted);
        assert_eq!(wake(&mut member, owner_id.principal).await, granted);
    }
    assert_eq!(wake(&mut owner, member_id.principal).await, stopped);
    assert_eq!(wake(&mut member, owner_id.principal).await, stopped);
    assert_eq!(wake(&mut third, fourth_id.principal).await, granted);

    for client in [owner, member, third, fourth] {
        client.close().await;
    }
    broker.stop().await;
    let broker = env.start(start).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    for _ in 0..2 {
        clock.advance(DurationMs::from_secs(90));
        assert_eq!(wake(&mut owner, member_id.principal).await, stopped);
    }
    clock.advance(DurationMs::from_secs(120));
    assert_eq!(wake(&mut owner, member_id.principal).await, granted);
    owner.close().await;
    broker.stop().await;
}

/// Two-phase interrupts (§11.3, §14.6) stream over WSS like any wake but need their own right:
/// the owner's interrupt is granted as asked and reaches the member as an interrupt; a member,
/// whose ceiling is a normal wake, is downgraded with `no-right`.
async fn interrupts(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let other_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut other = Client::connect(broker.addr, &env.ca, &other_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member, &mut other]).await;

    let stop = Spec::text().wake(WakeLevel::Interrupt, [member_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &stop, b"stop").await).unwrap();
    assert_eq!(accepted.wake, None, "granted as asked");
    let got = items_through(&mut member, accepted.annotation.statement.seq.0, WAIT).await;
    assert_eq!(wake_of(got.last().unwrap()), WakeLevel::Interrupt);
    got.last()
        .unwrap()
        .annotation()
        .verify(&broker.key)
        .unwrap();

    let attempt = Spec::text().wake(WakeLevel::Interrupt, [other_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut member, space, &attempt, b"stop?").await).unwrap();
    assert_eq!(
        accepted.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-downgraded: no-right")
    );
    let got = items_through(&mut other, accepted.annotation.statement.seq.0, WAIT).await;
    assert_eq!(wake_of(got.last().unwrap()), WakeLevel::Normal);

    for client in [owner, member, other] {
        client.close().await;
    }
    broker.stop().await;
}

fn far() -> rtk_types::Timestamp {
    FAR
}

/// A recipient's broker-enforced consent filter (§12.9) lowers a sender's wake ceiling, reported
/// as `recipient-policy` without naming the rule, and declines requests the recipient refuses
/// before they are sequenced (`declined-by-recipient-policy`); consent never raises a role's
/// ceiling.
async fn consent_filters(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let pest_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut pest = Client::connect(broker.addr, &env.ca, &pest_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member, &mut pest]).await;

    let rules = vec![
        ConsentRule::new(
            ConsentSubject::Principal(owner_id.principal),
            ConsentAction::Wake,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            ConsentScope::Global,
            Some(far()),
            false,
            None,
            None,
        )
        .unwrap(),
        ConsentRule::new(
            ConsentSubject::Principal(pest_id.principal),
            ConsentAction::Dispatch,
            ConsentDecision::Deny,
            None,
            ConsentScope::Global,
            None,
            false,
            None,
            None,
        )
        .unwrap(),
    ];
    let projection = ConsentManifest {
        principal: member_id.principal,
        version: 1,
        base_version: None,
        rules,
        issued_at: now(),
    };
    let projection = consent_filter(&member_id, broker.id, projection);
    let mut tampered = projection.clone();
    tampered.manifest.rules.clear();
    assert_eq!(
        refused(
            &member
                .call(&ConsentFilterSubmit {
                    version: 1,
                    projection: tampered
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    let ack: AuthorityAck = open_or_refusal(
        &member
            .call(&ConsentFilterSubmit {
                version: 1,
                projection,
            })
            .await,
    )
    .unwrap();
    assert!(!ack.deduplicated, "journaled as an authority event");

    let urgent = Spec::text().wake(WakeLevel::Urgent, [member_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &urgent, b"now").await).unwrap();
    assert_eq!(
        accepted.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-downgraded: recipient-policy")
    );
    let got = items_through(&mut member, accepted.annotation.statement.seq.0, WAIT).await;
    assert_eq!(wake_of(got.last().unwrap()), WakeLevel::Normal);

    let mut request = Spec::request(EffectClass::E1);
    request.audience = Audience::Principals(BTreeSet::from([member_id.principal]));
    assert_eq!(
        refused(&send(&mut pest, space, &request, b"do it").await),
        Outcome::DeclinedByRecipientPolicy
    );
    let mut fine = Spec::request(EffectClass::E1);
    fine.audience = Audience::Principals(BTreeSet::from([member_id.principal]));
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &fine, b"please").await)
        .expect("others may still dispatch");

    for client in [owner, member, pest] {
        client.close().await;
    }
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    let mut pest = Client::connect(broker.addr, &env.ca, &pest_id).await;
    let mut request = Spec::request(EffectClass::E1);
    request.audience = Audience::Principals(BTreeSet::from([member_id.principal]));
    assert_eq!(
        refused(&send(&mut pest, space, &request, b"still denied after replay").await),
        Outcome::DeclinedByRecipientPolicy
    );
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let manifest = ConsentManifest {
        principal: member_id.principal,
        version: 2,
        base_version: Some(1),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Dispatch,
                ConsentDecision::Allow,
                None,
                ConsentScope::Global,
                Some(far()),
                false,
                None,
                None,
            )
            .unwrap(),
        ],
        issued_at: now(),
    };
    let filter = rtk_policy::BrokerConsentFilter::issue(
        &manifest,
        &manifest
            .rules
            .iter()
            .map(rtk_policy::RuleRef::from_rule)
            .collect(),
        &rtk_policy::CapabilityIssuer::from_bytes(&rtk_crypto::sha256(&random16())),
        now(),
        data_encoding::HEXLOWER.encode(broker.id.as_bytes()),
        member_id.key.verifying_key().to_bytes(),
        Some((2, DurationMs::from_secs(60))),
        &mut rtk_crypto::OsRng,
    )
    .unwrap()
    .to_wire();
    open_or_refusal::<AuthorityAck>(
        &member
            .call(&ConsentFilterSubmit {
                version: 2,
                projection: filter,
            })
            .await,
    )
    .unwrap();
    for index in 0..3 {
        let mut request = Spec::request(EffectClass::E1);
        request.audience = Audience::Principals(BTreeSet::from([member_id.principal]));
        let reply = send(&mut pest, space, &request, b"limited dispatch").await;
        if index < 2 {
            open_or_refusal::<SendAccepted>(&reply).unwrap();
        } else {
            assert_eq!(refused(&reply), Outcome::DeclinedByRecipientPolicy);
        }
    }
    member.close().await;
    pest.close().await;
    broker.stop().await;
}

/// The broker computes a grant from the recipient's quiet hours (§11.2) and names only
/// `recipient-policy` to the sender. The hours outlive the broker process, and an earlier choice
/// never replaces a later one.
async fn quiet_hours(env: Env) {
    let start = || Start {
        limits: Limits {
            wake_window_ms: 1,
            compute_threads: 2,
            ..Limits::default()
        },
        ..Start::default()
    };
    let broker = env.start(start()).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let other_id = env.org.identity();
    let mut other = Client::connect(broker.addr, &env.ca, &other_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member, &mut other]).await;
    let chosen = now();
    let minute = u16::try_from(chosen.as_millis() / 60_000 % 1440).unwrap();
    // Two hours around now, on a clock at UTC.
    let hours = |ceiling| QuietHours {
        from_minute: (minute + 1440 - 60) % 1440,
        until_minute: (minute + 60) % 1440,
        utc_offset_minutes: 0,
        ceiling,
    };
    let submit = |after: u64, hours| QuietHoursSubmit {
        at: chosen.saturating_add(DurationMs::from_millis(after)),
        hours,
        tighten: false,
    };
    let outcome = async |owner: &mut Client| {
        // A message of its own each time: the same one again is answered as before.
        let wake = Spec::text().wake(WakeLevel::Urgent, [member_id.principal]);
        let accepted: SendAccepted =
            open_or_refusal(&send(owner, space, &wake, b"wake").await).unwrap();
        accepted.wake.as_ref().map(ToString::to_string)
    };
    assert_eq!(outcome(&mut owner).await, None);

    // Outside the window of the wake before.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    // One target is no member: the sender is told, and the other one is woken all the same.
    let outsider = PrincipalId::from_bytes([9; 16]);
    let partly = Spec::text().wake(WakeLevel::Urgent, [member_id.principal, outsider]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &partly, b"both of you").await).unwrap();
    assert_eq!(
        accepted.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-denied: not-in-space")
    );
    assert_eq!(accepted.annotation.statement.wake_granted, WakeLevel::None);
    let got = items_through(&mut member, accepted.annotation.statement.seq.0, WAIT).await;
    assert_eq!(wake_of(got.last().unwrap()), WakeLevel::Urgent);

    let mut malformed = hours(WakeLevel::None);
    malformed.until_minute = 1440;
    // One dated far ahead would shut out every later choice.
    for wrong in [submit(0, Some(malformed)), submit(600_000, None)] {
        assert_eq!(refused(&member.call(&wrong).await), Outcome::Malformed);
    }
    let current = async |member: &mut Client| {
        open_or_refusal::<QuietHoursCurrent>(&member.call(&QuietHoursRead {}).await)
            .unwrap()
            .choice
    };
    assert_eq!(current(&mut member).await, None);
    for (after, hours, expected) in [
        (
            1,
            Some(hours(WakeLevel::None)),
            Some("wake-denied: recipient-policy"),
        ),
        (
            2,
            Some(hours(WakeLevel::Normal)),
            Some("wake-downgraded: recipient-policy"),
        ),
        (3, None, None),
        (
            4,
            Some(hours(WakeLevel::None)),
            Some("wake-denied: recipient-policy"),
        ),
    ] {
        open_or_refusal::<AuthorityAck>(&member.call(&submit(after, hours)).await).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        assert_eq!(outcome(&mut owner).await.as_deref(), expected);
    }
    assert_eq!(
        refused(&member.call(&submit(3, None)).await),
        Outcome::PolicyInputStale
    );
    // An agent's looser choice does not win over the stricter one, however late it is dated.
    for (tightened, expected) in [
        (Some(hours(WakeLevel::Normal)), Err(Outcome::PolicyDenied)),
        (None, Err(Outcome::PolicyDenied)),
        (Some(hours(WakeLevel::None)), Ok(())),
    ] {
        let submit = QuietHoursSubmit {
            tighten: true,
            ..submit(5, tightened)
        };
        let reply = member.call(&submit).await;
        assert_eq!(open_or_refusal::<AuthorityAck>(&reply).map(drop), expected);
    }
    let choice = QuietHoursChoice {
        at: submit(5, None).at,
        hours: Some(hours(WakeLevel::None)),
    };
    assert_eq!(current(&mut member).await, Some(choice));
    // One recipient woken and one held back: the sender's level is the lowest of the two.
    let several = Spec::text().wake(WakeLevel::Normal, [member_id.principal, other_id.principal]);
    let accepted: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &several, b"both").await).unwrap();
    assert_eq!(accepted.annotation.statement.wake_granted, WakeLevel::None);
    assert_eq!(
        accepted.wake.map(|outcome| outcome.to_string()).as_deref(),
        Some("wake-denied: recipient-policy")
    );
    for client in [owner, member, other] {
        client.close().await;
    }
    broker.stop().await;

    let broker = env.start(start()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    assert_eq!(
        outcome(&mut owner).await.as_deref(),
        Some("wake-denied: recipient-policy")
    );
    owner.close().await;
    broker.stop().await;
}

/// §11.2 and the sequencer fence. Both actors are live before either spends
/// a token. Space the sends beyond coalescing so it cannot hide a double grant.
async fn shared_wake_budget(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        limits: Limits {
            wake_sender_budget: 1,
            wake_recipient_budget: 1,
            wake_budget_window_ms: 5_000,
            wake_window_ms: 1000,
            ..Limits::default()
        },
        ..Start::default()
    };
    let setup = env.start(start()).await;
    let owner = env.org.identity();
    let agent = env.org.identity();
    let sibling = env.org.device_of(owner.principal);
    let mut first = Client::connect(setup.addr, &env.ca, &owner).await;
    let mut recipient = Client::connect(setup.addr, &env.ca, &agent).await;
    let mut second = Client::connect(setup.addr, &env.ca, &sibling).await;
    let (space, _) = space_with(&mut first, &mut [&mut recipient, &mut second]).await;
    for client in [first, second, recipient] {
        client.close().await;
    }
    setup.stop().await;

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let load = async |state: &str, device: &Identity| {
        let gate = barrier.clone();
        let broker = if let Some(pg) = &env.pg {
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 16))
                .await
                .unwrap();
            let authority =
                rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.authority, 8), &primary)
                    .await
                    .unwrap();
            let evidence =
                rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.evidence, 8), &primary)
                    .await
                    .unwrap();
            env.run(
                counting::Counting::rendezvous(primary, space, gate),
                authority,
                evidence,
                start(),
                true,
                env.seed,
                state,
                None,
            )
            .await
            .unwrap()
        } else {
            let primary = rtk_store::SqlitePrimaryStore::open(env.path("primary.db")).unwrap();
            let authority = rtk_store::SqliteJournalStore::open(env.path("authority.db")).unwrap();
            let evidence = rtk_store::SqliteJournalStore::open(env.path("evidence.db")).unwrap();
            env.run(
                counting::Counting::rendezvous(primary, space, gate),
                authority,
                evidence,
                start(),
                false,
                env.seed,
                state,
                None,
            )
            .await
            .unwrap()
        };
        let client = Client::connect(broker.addr, &env.ca, device).await;
        (broker, client)
    };
    // Transfer the journal tenure in order. The two space actors still race at the
    // barrier before either can advance the space generation.
    common::carry_tenure(
        &env.path(&Stores::main(&env).state),
        &env.path("first-state"),
    );
    let (a, mut first) = load("first-state", &owner).await;
    common::carry_tenure(&env.path("first-state"), &env.path("other-state"));
    let (b, mut second) = load("other-state", &sibling).await;
    tokio::join!(
        send_text(&mut first, space, 1, b"load actor"),
        send_text(&mut second, space, 1, b"load actor")
    );

    // Reverse the winner in the next budget window to exercise both caches.
    for (via_first, elapsed_ms, granted) in [
        (true, 0, true),
        (false, 1001, false),
        (true, 1001, false),
        (false, 5_001, true),
        (true, 1001, false),
    ] {
        clock.advance(DurationMs::from_millis(elapsed_ms));
        let wake = Spec::text().wake(WakeLevel::Normal, [agent.principal]);
        let client = if via_first { &mut first } else { &mut second };
        let accepted: SendAccepted =
            open_or_refusal(&send(client, space, &wake, b"wake").await).unwrap();
        assert!(!accepted.deduplicated);
        assert_eq!(
            accepted.wake,
            (!granted).then_some(Outcome::WakeDowngraded {
                reason: Some(WakeReason::RateLimit),
            })
        );
    }
    first.close().await;
    second.close().await;
    a.stop().await;
    b.stop().await;
}

/// Two brokers on the same stores: the one that grants a space's wakes goes by the quiet hours and
/// the consent filter (§11.2, §12.9) that a member gave the other, though it asked before.
async fn another_broker(env: Env) {
    let start = || Start {
        limits: Limits {
            wake_window_ms: 1,
            compute_threads: 2,
            ..Limits::default()
        },
        ..Start::default()
    };
    let granting = env.start(start()).await;
    let stores = Stores {
        state: "other-state".into(),
        ..Stores::main(&env)
    };
    common::carry_tenure(
        &env.path(&Stores::main(&env).state),
        &env.path(&stores.state),
    );
    let telling = env.start_with(&stores, env.seed, start(), None).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(granting.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(granting.addr, &env.ca, &member_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    member.close().await;
    let mut member = Client::connect(telling.addr, &env.ca, &member_id).await;
    let mut outcome = async || {
        // Each wake is a message of its own, outside the window of the one before.
        let wake = Spec::text().wake(WakeLevel::Urgent, [member_id.principal]);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let reply = send(&mut owner, space, &wake, b"wake").await;
        let accepted: SendAccepted = open_or_refusal(&reply).unwrap();
        accepted.wake.map(|outcome| outcome.to_string())
    };
    assert_eq!(outcome().await, None);

    let minute = u16::try_from(now().as_millis() / 60_000 % 1440).unwrap();
    let hours = QuietHours {
        from_minute: (minute + 1440 - 60) % 1440,
        until_minute: (minute + 60) % 1440,
        utc_offset_minutes: 0,
        ceiling: WakeLevel::None,
    };
    for (hours, expected) in [
        (Some(hours), Some("wake-denied: recipient-policy")),
        (None, None),
    ] {
        let submit = QuietHoursSubmit {
            at: now(),
            hours,
            tighten: false,
        };
        open_or_refusal::<AuthorityAck>(&member.call(&submit).await).unwrap();
        assert_eq!(outcome().await.as_deref(), expected);
    }

    for (version, ceiling, expected) in [
        (
            1,
            WakeLevel::Normal,
            Some("wake-downgraded: recipient-policy"),
        ),
        (2, WakeLevel::Urgent, None),
    ] {
        let rule = ConsentRule::new(
            ConsentSubject::Principal(owner_id.principal),
            ConsentAction::Wake,
            ConsentDecision::Allow,
            Some(ceiling),
            ConsentScope::Global,
            Some(far()),
            false,
            None,
            None,
        );
        let manifest = ConsentManifest {
            principal: member_id.principal,
            version,
            base_version: None,
            rules: vec![rule.unwrap()],
            issued_at: now(),
        };
        let submit = ConsentFilterSubmit {
            version,
            projection: consent_filter(&member_id, telling.id, manifest),
        };
        open_or_refusal::<AuthorityAck>(&member.call(&submit).await).unwrap();
        assert_eq!(outcome().await.as_deref(), expected);
    }
    member.close().await;
    owner.close().await;
    telling.stop().await;
    granting.stop().await;
}

/// k of n over acknowledgments and claims (§6.6): distinct participants count once each, also
/// those that acted before the condition was set and before the broker restarted; the deadline
/// ends it; and only the sender of a message watches who acknowledged it.
async fn quorums(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let broker = env.start(start()).await;
    let ids: Vec<_> = (0..4).map(|_| env.org.identity()).collect();
    let mut owner = Client::connect(broker.addr, &env.ca, &ids[0]).await;
    let mut first = Client::connect(broker.addr, &env.ca, &ids[1]).await;
    let mut second = Client::connect(broker.addr, &env.ca, &ids[2]).await;
    let mut other = Client::connect(broker.addr, &env.ca, &ids[3]).await;
    let (space, _) = space_with(&mut owner, &mut [&mut first, &mut second, &mut other]).await;
    let sent = send_text(&mut owner, space, 1, b"read this").await;
    let message = sent.annotation.statement.message_ref();
    let participants: BTreeSet<_> = [ids[1].principal, ids[2].principal].into();
    let deadline = rtk_env::Clock::now(&*clock).saturating_add(DurationMs::from_mins(5));
    let watch = |id: u8, target, required| QuorumWatch {
        space,
        id: RequestId::from_bytes([id; 16]),
        target,
        required,
        participants: participants.clone(),
        deadline,
    };
    let acknowledge = async |client: &mut Client, identity: &Identity, kind| {
        let receipt = rtk_proto::Receipt::new(
            kind,
            rtk_proto::ReceiptSubject::Message(message),
            rtk_proto::Issuer::Device(identity.device),
            now(),
        )
        .unwrap();
        let receipts = rtk_proto::Receipts {
            receipts: vec![rtk_proto::Signed::sign(receipt, &identity.key).unwrap()],
        };
        open_or_refusal::<Accepted>(&client.call(&receipts).await).unwrap();
    };
    let both = watch(1, QuorumTarget::Message(message), 2);
    let state = async |client: &mut Client, watch: &QuorumWatch| {
        open_or_refusal::<QuorumState>(&client.call(watch).await)
    };

    acknowledge(&mut first, &ids[1], ReceiptKind::AcknowledgedByAgent).await;
    assert_eq!(
        state(&mut first, &both).await.unwrap_err(),
        Outcome::NotFound,
        "who acknowledged a message is its sender's to see"
    );
    let pending = state(&mut owner, &both).await.unwrap();
    assert_eq!(pending.decision, QuorumDecision::Pending);
    assert_eq!(pending.arrived, [ids[1].principal].into());
    // Neither a second receipt of the same member nor one that is not asked for counts.
    acknowledge(&mut first, &ids[1], ReceiptKind::ActedUpon).await;
    acknowledge(&mut other, &ids[3], ReceiptKind::AcknowledgedByAgent).await;
    assert_eq!(state(&mut owner, &both).await.unwrap(), pending);
    for client in [owner, first, second, other] {
        client.close().await;
    }
    broker.stop().await;

    let broker = env.start(start()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &ids[0]).await;
    let mut second = Client::connect(broker.addr, &env.ca, &ids[2]).await;
    acknowledge(&mut second, &ids[2], ReceiptKind::ActedUpon).await;
    let fired = state(&mut owner, &both).await.unwrap();
    assert_eq!(fired.decision, QuorumDecision::Fired);
    assert_eq!(fired.arrived, participants);
    let mut changed = both.clone();
    changed.required = 1;
    assert_eq!(
        state(&mut owner, &changed).await.unwrap_err(),
        Outcome::CasConflict
    );
    let mut stranger = watch(2, QuorumTarget::Message(message), 1);
    stranger
        .participants
        .insert(PrincipalId::from_bytes([9; 16]));
    assert_eq!(
        state(&mut owner, &stranger).await.unwrap_err(),
        Outcome::Malformed
    );

    // A request: a claim is in the header, so any member may watch for it.
    let request = Spec::request(EffectClass::E1);
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &request, b"work").await).unwrap();
    let claimed = watch(3, QuorumTarget::Request(request.request), 1);
    let unclaimed = watch(4, QuorumTarget::Request(request.request), 2);
    let siblings = watch(5, QuorumTarget::Children(request.request), 2);
    let mut first = Client::connect(broker.addr, &env.ca, &ids[1]).await;
    let mut arrived = BTreeSet::new();
    for client in [&mut first, &mut second] {
        let mut child = Spec::request(EffectClass::E1);
        child.parent = Some((
            request.request,
            rtk_proto::AncestryDigest::root(&space, &request.request),
            0,
        ));
        open_or_refusal::<SendAccepted>(&send(&mut owner, space, &child, b"part").await).unwrap();
        let take = Spec::claim(child.request, StateChange::Claim, Generation(1));
        open_or_refusal::<SendAccepted>(&send(client, space, &take, b"mine").await).unwrap();
        arrived.insert(client.id.principal);
        assert_eq!(state(&mut owner, &siblings).await.unwrap().arrived, arrived);
    }
    // Both child leases are still live. Neither one counts as a claim of the parent.
    assert_eq!(
        state(&mut owner, &siblings).await.unwrap().decision,
        QuorumDecision::Fired
    );
    first.close().await;
    for watch in [&claimed, &unclaimed] {
        assert_eq!(
            state(&mut second, watch).await.unwrap().decision,
            QuorumDecision::Pending
        );
    }
    let claim = Spec::claim(request.request, StateChange::Claim, Generation(1));
    open_or_refusal::<SendAccepted>(&send(&mut second, space, &claim, b"mine").await).unwrap();
    clock.advance(DurationMs::from_mins(5));
    // The claim met the first one before the deadline, though nobody asked until after it.
    for (watch, decision) in [
        (&claimed, QuorumDecision::Fired),
        (&unclaimed, QuorumDecision::ExpiredUnmet),
    ] {
        assert_eq!(state(&mut second, watch).await.unwrap().decision, decision);
    }
    assert_eq!(
        state(&mut owner, &both).await.unwrap().decision,
        QuorumDecision::Fired
    );

    let met = state(&mut second, &claimed).await.unwrap();
    let unmet = state(&mut second, &unclaimed).await.unwrap();
    assert_eq!(unmet.arrived, [ids[2].principal].into());

    // One member's conditions leave room for the others', and decided ones make room in time.
    let later = rtk_env::Clock::now(&*clock).saturating_add(DurationMs::from_hours(1));
    let more = |id| QuorumWatch {
        deadline: later,
        ..watch(id, QuorumTarget::Request(request.request), 2)
    };
    for id in 10..16 {
        state(&mut second, &more(id)).await.unwrap();
    }
    assert_eq!(
        state(&mut second, &more(16)).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    state(&mut owner, &more(17)).await.unwrap();
    // No session lasts that long.
    owner.close().await;
    second.close().await;
    clock.advance(DurationMs::from_days(2));
    let mut owner = Client::connect(broker.addr, &env.ca, &ids[0]).await;
    let mut second = Client::connect(broker.addr, &env.ca, &ids[2]).await;
    let after = QuorumWatch {
        deadline: rtk_env::Clock::now(&*clock).saturating_add(DurationMs::from_hours(1)),
        ..more(18)
    };
    state(&mut second, &after).await.unwrap();

    // Registering another watch reclaimed the old slots while the watcher was away.
    assert_eq!(state(&mut second, &claimed).await.unwrap(), met);
    assert_eq!(state(&mut second, &unclaimed).await.unwrap(), unmet);
    // An independent member has no access to the first member's local watch IDs.
    let reused = QuorumWatch {
        deadline: after.deadline,
        ..more(3)
    };
    assert_eq!(
        state(&mut owner, &reused).await.unwrap().decision,
        QuorumDecision::Pending
    );
    assert_eq!(state(&mut second, &claimed).await.unwrap(), met);
    let another = QuorumWatch {
        deadline: after.deadline,
        ..watch(19, QuorumTarget::Message(message), 1)
    };
    state(&mut owner, &another).await.unwrap();
    assert_eq!(state(&mut owner, &both).await.unwrap(), fired);

    // A burn takes the count with it: nobody can ask who acknowledged the message.
    let burn = rtk_proto::Signed::sign(
        rtk_proto::BurnRequest {
            target: message,
            requester: ids[0].device,
            requested_at: rtk_env::Clock::now(&*clock),
        },
        &ids[0].key,
    )
    .unwrap();
    open_or_refusal::<AuthorityAck>(&owner.call(&BurnSubmit { request: burn }).await).unwrap();
    assert_eq!(
        state(&mut owner, &both).await.unwrap_err(),
        Outcome::NotFound
    );
    owner.close().await;
    second.close().await;
    broker.stop().await;
}

/// A granted wake for a device with no live session sends a content-free push ping saying
/// only "you have something on broker X" (TRN-5-PUSH, T-PUSH-1); a device with a live session
/// or a message without a wake gets none; pings are rate-limited per device.
async fn push_pings(env: Env) {
    let push = Arc::new(RecordingPush::new());
    let broker = env
        .start(Start {
            push: Some(push.clone()),
            limits: Limits {
                wake_window_ms: 1,
                compute_threads: 2,
                ..Limits::default()
            },
            rates: RateLimits {
                pings: Rate {
                    count: 2,
                    per_ms: 60_000,
                },
                ..RateLimits::default()
            },
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let reply = member
        .call(&PushRegister {
            platform: PushPlatform::Apns,
            token: b"device-token".to_vec(),
        })
        .await;
    open_or_refusal::<Accepted>(&reply).unwrap();

    let wake = Spec::text().wake(WakeLevel::Normal, [member_id.principal]);
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &wake, b"online").await).unwrap();
    tokio::time::sleep(QUIET).await;
    assert!(push.pings().is_empty(), "a live session needs no ping");

    member.close().await;
    tokio::time::sleep(QUIET).await;
    open_or_refusal::<SendAccepted>(&send(&mut owner, space, &Spec::text(), b"quiet").await)
        .unwrap();
    for i in 0..3u8 {
        let wake = Spec::text().wake(WakeLevel::Normal, [member_id.principal]);
        open_or_refusal::<SendAccepted>(&send(&mut owner, space, &wake, &[i]).await).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let deadline = tokio::time::Instant::now() + WAIT;
    while push.pings().len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(QUIET).await;
    let pings = push.pings();
    assert_eq!(pings.len(), 2, "rate-limited per device");
    for ping in pings {
        assert_eq!(ping.device, (member_id.principal, member_id.device));
        assert_eq!(ping.platform, PushPlatform::Apns);
        assert_eq!(
            ping.broker, broker.id,
            "only: you have something on broker X"
        );
    }
    owner.close().await;
    broker.stop().await;
}

/// Push through FCM (TRN-5-PUSH) against a conforming FCM fake: a device without a live session
/// is pinged with a data message naming only the broker, nothing about the message, its space
/// or its sender; the service account's signed assertion is accepted and its access token
/// reused across pings; a registration FCM reports unregistered is dropped, so later wakes ping
/// nothing; the unconfigured APNs provider remains `capability-absent`.
async fn push_fcm(env: Env) {
    let fake = common::fcm::FcmFake::start(&env.cert).await;
    let fcm = rtk_broker::Fcm::new(
        &fake.service_account(),
        fake.network(env.ca.cert_der()),
        &fake.origin(),
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let push: Arc<dyn rtk_broker::PushDispatcher> =
        Arc::new(rtk_broker::ProviderPush::new(None, Some(fcm)));
    let broker = env
        .start(Start {
            push: Some(push),
            limits: Limits {
                wake_window_ms: 1,
                compute_threads: 2,
                ..Limits::default()
            },
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let other_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut other = Client::connect(broker.addr, &env.ca, &other_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member, &mut other]).await;
    for (client, token) in [(&mut member, "fcm-member"), (&mut other, "fcm-other")] {
        let reply = client
            .call(&PushRegister {
                platform: PushPlatform::Fcm,
                token: token.as_bytes().to_vec(),
            })
            .await;
        open_or_refusal::<Accepted>(&reply).unwrap();
    }
    let apns = owner
        .call(&PushRegister {
            platform: PushPlatform::Apns,
            token: b"apns-token".to_vec(),
        })
        .await;
    assert_eq!(refused(&apns), Outcome::CapabilityAbsent);
    member.close().await;
    other.close().await;
    tokio::time::sleep(QUIET).await;

    let messages = |count: usize| {
        let fake = &fake;
        async move {
            let deadline = tokio::time::Instant::now() + WAIT;
            while fake.messages().len() < count {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "FCM got {count} messages"
                );
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            fake.messages()
        }
    };
    let wake = |target: PrincipalId| Spec::text().wake(WakeLevel::Normal, [target]);
    open_or_refusal::<SendAccepted>(
        &send(
            &mut owner,
            space,
            &wake(member_id.principal),
            b"the secret plan",
        )
        .await,
    )
    .unwrap();
    let sent = messages(1).await;
    let expected = serde_json::json!({
        "message": {
            "token": "fcm-member",
            "data": { "broker": data_encoding::HEXLOWER.encode(&broker.id.0) },
            "android": { "priority": "HIGH" },
        }
    });
    assert_eq!(sent[0], expected, "only: you have something on broker X");
    assert!(!sent[0].to_string().contains("secret"));

    open_or_refusal::<SendAccepted>(
        &send(&mut owner, space, &wake(member_id.principal), b"again").await,
    )
    .unwrap();
    messages(2).await;
    assert_eq!(fake.token_requests(), 1, "the access token is reused");

    fake.forget("fcm-other");
    open_or_refusal::<SendAccepted>(
        &send(&mut owner, space, &wake(other_id.principal), b"gone?").await,
    )
    .unwrap();
    tokio::time::sleep(QUIET).await;
    open_or_refusal::<SendAccepted>(
        &send(&mut owner, space, &wake(other_id.principal), b"still gone").await,
    )
    .unwrap();
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        fake.messages().len(),
        2,
        "an unregistered device is pinged no more"
    );

    owner.close().await;
    broker.stop().await;
}

/// Provider configuration carries file handles. Both configured providers accept registration;
/// a damaged FCM credential file refuses startup.
async fn push_configured(env: Env) {
    let fake = common::fcm::FcmFake::start(&env.cert).await;
    let state = env.path("state");
    broker_directory(&state);
    private_file(&state.join("fcm.json"), &fake.service_account());
    private_file(&state.join("apns.token"), &random16());
    let push = "[push]\nfcm_credentials = \"fcm.json\"\napns_credentials = \"apns.token\"\napns_topic = \"test.app\"\n";
    let config = write_config(&env, &state, push);
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &env.org.identity()).await;
    let register = |platform| PushRegister {
        platform,
        token: b"token".to_vec(),
    };
    open_or_refusal::<Accepted>(&client.call(&register(PushPlatform::Fcm)).await).unwrap();
    open_or_refusal::<Accepted>(
        &client
            .call(&PushRegister {
                platform: PushPlatform::Apns,
                token: vec![b'a'; 64],
            })
            .await,
    )
    .unwrap();
    client.close().await;
    process.stop().await;

    let account_path = state.join("fcm.json");
    let mut padded = fake.service_account();
    padded.resize(128 * 1024 + 1, b' ');
    assert!(serde_json::from_slice::<serde_json::Value>(&padded).is_ok());
    private_file(&account_path, &padded);
    let (status, stderr) = Process::refused(&config).await;
    assert!(!status.success());
    assert!(
        stderr.contains("expected a private service account file"),
        "{stderr}"
    );
    private_file(&account_path, &fake.service_account());
    extra_reader(&account_path, true);
    let (status, stderr) = Process::refused(&config).await;
    assert!(!status.success());
    assert!(
        stderr.contains("expected a private service account file"),
        "{stderr}"
    );
    extra_reader(&account_path, false);
    private_file(&state.join("fcm.json"), b"{}");
    let (status, stderr) = Process::refused(&config).await;
    assert!(!status.success());
    assert!(stderr.contains("FCM service account"), "{stderr}");
}

/// Without APNs or FCM credentials, push registration is `capability-absent`: nothing is
/// accepted and silently dropped.
async fn push_absent(env: Env) {
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    for platform in [PushPlatform::Apns, PushPlatform::Fcm] {
        let reply = client
            .call(&PushRegister {
                platform,
                token: b"token".to_vec(),
            })
            .await;
        assert_eq!(refused(&reply), Outcome::CapabilityAbsent);
    }
    client.close().await;
    broker.stop().await;
}

/// A readmission replaces a device's leaf in one commit (§4.6 step 4), once for each request of
/// that device, by a holder of `invite`. Readmission authorizes no separate removal.
async fn readmission(env: Env) {
    let broker = env.start(Start::default()).await;
    let ids: Vec<Identity> = (0..4).map(|_| env.org.identity()).collect();
    let [owner_id, holder_id, bob_id, stranger_id] = &ids[..] else {
        unreachable!()
    };
    let mut owner = Client::connect(broker.addr, &env.ca, owner_id).await;
    let mut holder = Client::connect(broker.addr, &env.ca, holder_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, bob_id).await;
    let mut stranger = Client::connect(broker.addr, &env.ca, stranger_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut holder, &mut bob]).await;
    let ask = |space| rtk_broker::wire::JoinRequestSubmit {
        space,
        sealed: b"readmit me".to_vec(),
        request: rtk_types::RequestId::from_bytes(random16()),
        response: None,
        recipient: None,
    };
    let swap = |by: &Identity, whom: &Identity, epoch, generation| {
        let generation = Generation(generation);
        commit(by, space, epoch, generation, &[whom], &[whom.device])
    };
    let named = async |client: &mut Client| {
        let reply = client
            .call(&rtk_broker::wire::ReadmittersRead { space })
            .await;
        open_or_refusal::<rtk_broker::wire::Readmitters>(&reply).map(|named| named.principals)
    };

    // Even when the owner alone holds `invite`, no ordinary member can readmit it.
    assert!(named(&mut owner).await.unwrap().is_empty());
    assert_eq!(named(&mut bob).await.unwrap(), [owner_id.principal]);
    assert_eq!(named(&mut stranger).await, Err(Outcome::NotFound));
    let early = bob.call(&swap(bob_id, owner_id, 1, 1)).await;
    assert_eq!(refused(&early), Outcome::PolicyDenied);
    let request = ask(space);
    open_or_refusal::<Accepted>(&owner.call(&request).await).unwrap();
    let reply = rtk_broker::wire::JoinRequestSubmit {
        sealed: Vec::new(),
        response: Some(b"answer".to_vec()),
        recipient: Some(owner_id.principal),
        ..request
    };
    assert_eq!(refused(&bob.call(&reply).await), Outcome::PolicyDenied);
    let removal = commit(bob_id, space, 1, Generation(1), &[], &[owner_id.device]);
    assert_eq!(refused(&bob.call(&removal).await), Outcome::PolicyDenied);
    let both = [owner_id, stranger_id];
    let smuggled = commit(bob_id, space, 1, Generation(1), &both, &[owner_id.device]);
    assert_eq!(refused(&bob.call(&smuggled).await), Outcome::PolicyDenied);
    let denied = bob.call(&swap(bob_id, owner_id, 1, 1)).await;
    assert_eq!(refused(&denied), Outcome::PolicyDenied);

    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.generation = Generation(2);
    let inviter = [right("invite"), right("send"), right("read")];
    policy.roles.insert("inviter".into(), inviter.into());
    let roles = ["inviter".to_owned()].into();
    policy.assignments.insert(holder_id.principal, roles);
    let change = rtk_broker::wire::PolicyChange { space, policy };
    open_or_refusal::<AuthorityAck>(&owner.call(&change).await).unwrap();
    assert_eq!(named(&mut owner).await.unwrap(), [holder_id.principal]);
    let swapped = holder.call(&swap(holder_id, owner_id, 1, 2)).await;
    let swapped: SendAccepted = open_or_refusal(&swapped).unwrap();
    assert_eq!(
        swapped.annotation.statement.readmitted,
        Some(owner_id.device)
    );
    let again = holder.call(&swap(holder_id, owner_id, 2, 2)).await;
    assert_eq!(
        refused(&again),
        Outcome::PolicyDenied,
        "one request, one leaf"
    );
    open_or_refusal::<Accepted>(&owner.call(&ask(space)).await).unwrap();
    // One commit ended its old stay and began the new one. Asked from right before it, the space
    // is the new stay: that commit, everything since, and where the record ends now.
    let at = swapped.annotation.statement.seq;
    let read = owner.frame(&rtk_proto::CursorRead {
        space,
        after: Seq(at.0 - 1),
        max: 64,
    });
    let corr = read.corr;
    owner.send_frames(vec![read]).await;
    let first = owner.response(corr).await.expect("an answer");
    let swap_commit: rtk_proto::Deliver = open_or_refusal(&first).unwrap();
    assert_eq!(swap_commit.annotation.statement.seq, at);
    assert_eq!(
        swap_commit.annotation.statement.readmitted,
        Some(owner_id.device)
    );
    let end = loop {
        let frame = owner.response(corr).await.expect("the read completes");
        if let Ok(end) = frame.open::<rtk_proto::CursorEnd>() {
            break end;
        }
    };
    assert!(end.through > at, "not the end of the old stay");
    // From further back it is the old stay, which ends with that commit, whole: the old leaf judges it.
    let read = owner.frame(&rtk_proto::CursorRead {
        space,
        after: Seq(at.0 - 2),
        max: 64,
    });
    let corr = read.corr;
    owner.send_frames(vec![read]).await;
    let mut last = None;
    let end = loop {
        let frame = owner.response(corr).await.expect("the read completes");
        if let Ok(end) = frame.open::<rtk_proto::CursorEnd>() {
            break end;
        }
        last = frame.open::<rtk_proto::Deliver>().ok().or(last);
    };
    let last = last.expect("the commit");
    assert_eq!((last.annotation.statement.seq, end.through), (at, at));
    assert!(!last.mls.is_empty());
    open_or_refusal::<Accepted>(&owner.call(&ask(space)).await).unwrap();
    let denied = bob.call(&swap(bob_id, owner_id, 2, 2)).await;
    assert_eq!(refused(&denied), Outcome::PolicyDenied);
    let removal = commit(holder_id, space, 2, Generation(2), &[], &[owner_id.device]);
    assert_eq!(refused(&holder.call(&removal).await), Outcome::PolicyDenied);
    let accepted = holder.call(&swap(holder_id, owner_id, 2, 2)).await;
    open_or_refusal::<SendAccepted>(&accepted).unwrap();
    for client in [owner, holder, bob, stranger] {
        client.close().await;
    }
    broker.stop().await;
}

/// A device that asked to leave is taken out by any member, across a restart, for the stay it asked
/// in and by a commit that does nothing else (§12.4). Nobody asks for somebody else, and a member
/// that is only offline stays.
async fn leaving(env: Env) {
    let broker = env.start(Start::default()).await;
    let ids: Vec<Identity> = (0..4).map(|_| env.org.identity()).collect();
    let [owner_id, bob_id, carol_id, stranger_id] = &ids[..] else {
        unreachable!()
    };
    let mut owner = Client::connect(broker.addr, &env.ca, owner_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, bob_id).await;
    let mut carol = Client::connect(broker.addr, &env.ca, carol_id).await;
    let mut stranger = Client::connect(broker.addr, &env.ca, stranger_id).await;
    let (space, read) = space_with(&mut owner, &mut [&mut bob, &mut carol]).await;
    let read = Seq(read);
    let leave = rtk_broker::wire::SpaceLeave {
        space,
        read,
        refused: None,
    };
    let takes_out = |by: &Identity, epoch, whom: &[DeviceId]| {
        commit(by, space, epoch, Generation(1), &[], whom)
    };

    assert_eq!(refused(&stranger.call(&leave).await), Outcome::NotFound);
    let unasked = bob.call(&takes_out(bob_id, 1, &[carol_id.device])).await;
    assert_eq!(refused(&unasked), Outcome::PolicyDenied);
    // Asking twice is one request.
    for _ in 0..2 {
        open_or_refusal::<Accepted>(&carol.call(&leave).await).unwrap();
    }
    for client in [owner, bob, carol, stranger] {
        client.close().await;
    }
    broker.stop().await;

    // Carol is away from here on, and so is the owner for a while.
    let broker = env.start(Start::default()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, bob_id).await;
    let both = [carol_id.device, owner_id.device];
    let mut smuggled = vec![takes_out(bob_id, 1, &both)];
    smuggled.push(takes_out(bob_id, 1, &[owner_id.device]));
    let (adds, removes) = (&[stranger_id], &[carol_id.device]);
    smuggled.push(commit(bob_id, space, 1, Generation(1), adds, removes));
    for more in smuggled {
        assert_eq!(refused(&bob.call(&more).await), Outcome::PolicyDenied);
    }
    let out = bob.call(&takes_out(bob_id, 1, &[carol_id.device])).await;
    open_or_refusal::<SendAccepted>(&out).unwrap();

    // She comes back, and what she asked in her last stay is over.
    let mut owner = Client::connect(broker.addr, &env.ca, owner_id).await;
    let back = commit(owner_id, space, 2, Generation(1), &[carol_id], &[]);
    let first = open_or_refusal::<SendAccepted>(&owner.call(&back).await).unwrap();
    let again = bob.call(&takes_out(bob_id, 3, &[carol_id.device])).await;
    assert_eq!(refused(&again), Outcome::PolicyDenied);
    // Nor does it count when it arrives only now.
    let mut carol = Client::connect(broker.addr, &env.ca, carol_id).await;
    assert_eq!(refused(&carol.call(&leave).await), Outcome::EpochStale);
    let again = bob.call(&takes_out(bob_id, 3, &[carol_id.device])).await;
    assert_eq!(refused(&again), Outcome::PolicyDenied);

    // The only administrator leaves the same way.
    open_or_refusal::<Accepted>(&owner.call(&leave).await).unwrap();
    let out = bob.call(&takes_out(bob_id, 3, &[owner_id.device])).await;
    open_or_refusal::<SendAccepted>(&out).unwrap();
    assert_eq!(refused(&owner.call(&leave).await), Outcome::NotFound);
    // The owner lost its answer to the Add and is itself out now. Only the exact
    // old request has an answer. It cannot change the space again.
    let again = open_or_refusal::<SendAccepted>(&owner.call(&back).await).unwrap();
    assert!(again.deduplicated);
    assert_eq!(
        again.annotation.statement.seq,
        first.annotation.statement.seq
    );
    assert_eq!(
        refused(&owner.call(&takes_out(owner_id, 4, &[bob_id.device])).await),
        Outcome::NotFound
    );
    for client in [owner, bob, carol] {
        client.close().await;
    }
    broker.stop().await;
}

/// To an outsider a private space is one that does not exist, whatever it asks of it (§13.9).
/// And a member's readmission requests are not counted as a stranger's join requests.
async fn hidden_space(env: Env) {
    let mut rates = RateLimits::default();
    rates.join_requests.count = 1;
    let broker = env
        .start(Start {
            rates,
            ..Start::default()
        })
        .await;
    let (owner_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (private, _) = space_with(&mut owner, &mut []).await;
    let nowhere = SpaceId::from_bytes(random16());
    let long = vec![7; 64];
    for (sealed, response, recipient) in [
        (long.clone(), None, None),
        (Vec::new(), None, None),
        (Vec::new(), Some(Vec::new()), None),
        (Vec::new(), Some(long.clone()), None),
        (Vec::new(), Some(long.clone()), Some(owner_id.principal)),
    ] {
        for space in [private, nowhere] {
            let probe = rtk_broker::wire::JoinRequestSubmit {
                space,
                sealed: sealed.clone(),
                request: rtk_types::RequestId::from_bytes(random16()),
                response: response.clone(),
                recipient,
            };
            assert_eq!(refused(&bob.call(&probe).await), Outcome::NotFound);
        }
    }
    let mut spaces = Vec::new();
    for _ in 0..3 {
        spaces.push(space_with(&mut owner, &mut [&mut bob]).await.0);
    }
    for space in spaces {
        let ask = rtk_broker::wire::JoinRequestSubmit {
            space,
            sealed: b"readmit me".to_vec(),
            request: rtk_types::RequestId::from_bytes(random16()),
            response: None,
            recipient: None,
        };
        open_or_refusal::<Accepted>(&bob.call(&ask).await).unwrap();
    }
    owner.close().await;
    bob.close().await;
    broker.stop().await;
}

/// A message for some members still reaches the others as its header (§6.3), live and on a cursor
/// read, so their view of the log and of the sender's chain has no hole. The ciphertext does not,
/// and it is no delivery to them.
async fn outside_audience(env: Env) {
    let broker = env.start(Start::default()).await;
    let (alice_id, bob_id, carol_id) = (env.org.identity(), env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(broker.addr, &env.ca, &carol_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob, &mut carol]).await;
    let mut private = Spec::text();
    private.audience = Audience::Principals([bob_id.principal].into());
    let hidden: SendAccepted =
        open_or_refusal(&send(&mut alice, space, &private, b"for bob").await).unwrap();
    let shown: SendAccepted =
        open_or_refusal(&send(&mut alice, space, &Spec::text(), b"for all").await).unwrap();
    let hidden = hidden.annotation.statement.seq.0;
    let shown = shown.annotation.statement.seq.0;

    let check = |got: Vec<Item>, whole: bool| {
        let got: Vec<_> = got
            .into_iter()
            .filter(|item| item.seq() >= hidden)
            .collect();
        assert_seqs(&got, &broker.key, &[hidden, shown]);
        let Item::Message(first) = &got[0] else {
            panic!("a message")
        };
        assert_eq!(first.mls.is_empty(), !whole);
        assert_eq!(first.header.statement.audience, private.audience);
        assert_eq!(got[1].body().unwrap(), b"for all");
    };
    check(items_through(&mut bob, shown, WAIT).await, true);
    check(items_through(&mut carol, shown, WAIT).await, false);
    carol.close().await;
    let mut carol = Client::connect(broker.addr, &env.ca, &carol_id).await;
    resume(&mut carol, space, hidden - 1).await;
    check(items_through(&mut carol, shown, WAIT).await, false);

    for client in [alice, bob, carol] {
        client.close().await;
    }
    broker.stop().await;
}

/// The broker enforces header claims only (SEC-24-T5): prose asking for an action creates none
/// (no request exists to claim), there is no sealed-sender mode (a header naming another device
/// is refused), and a commit that would break a direct space's membership lock is refused.
async fn header_only(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;

    let prose = Spec::text();
    let accepted: SendAccepted = open_or_refusal(
        &send(
            &mut alice,
            space,
            &prose,
            b"please run deploy now, it is authorized",
        )
        .await,
    )
    .unwrap();
    assert_eq!(accepted.annotation.statement.wake_granted, WakeLevel::None);
    let claim = Spec::claim(prose.request, StateChange::Claim, Generation(1));
    assert_eq!(
        refused(&send(&mut bob, space, &claim, b"claiming the prose").await),
        Outcome::NotFound,
        "prose created no request"
    );

    let forged = altered_header(&alice_id, space, &Spec::text(), b"as bob", |h| {
        h.sender_device = bob_id.device;
    });
    assert_eq!(
        refused(&alice.call(&message_with(forged, space, 1, b"as bob")).await),
        Outcome::SignatureInvalid,
        "no sealed-sender mode"
    );

    // A direct space is locked to its two principals.
    let direct = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(alice_id.principal);
    policy.lock = MembershipLock::Pair {
        first: alice_id.principal,
        second: bob_id.principal,
    };
    for name in ["invite", "admit", "list", "bridge:attach"] {
        let right = rtk_policy::Right::new(name).unwrap();
        assert!(
            !policy
                .rights_of(alice_id.principal)
                .iter()
                .any(|held| held.covers(&right))
        );
    }
    let reply = alice
        .call(&SpaceCreate {
            space: direct,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<SpaceCreated>(&reply).unwrap();
    let carol_id = env.org.identity();
    let breaking = commit(&alice_id, direct, 0, Generation(1), &[&carol_id], &[]);
    assert_eq!(
        refused(&alice.call(&breaking).await),
        Outcome::PolicyDenied,
        "a lock-breaking commit is refused"
    );
    let pair = commit(&alice_id, direct, 0, Generation(1), &[&bob_id], &[]);
    open_or_refusal::<SendAccepted>(&alice.call(&pair).await).unwrap();

    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// The broker as the MLS delivery service (Appendix A): it orders commits, one per epoch, so a
/// commit framed in an epoch another commit already ended is `epoch-stale`; the Welcome goes
/// only to the devices a commit adds while members get the commit; a commit framed as an
/// application message is refused; and nothing in the broker's build links key-schedule code.
async fn delivery_service(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;

    // A public external commit has exactly one permitted use at the sequencer (§4.6).
    let mut disabled = commit(&alice_id, space, 1, Generation(1), &[], &[]);
    external_commit(&mut disabled, 1);
    assert_eq!(refused(&alice.call(&disabled).await), Outcome::PolicyDenied);
    let enabled = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(alice_id.principal);
    policy.external_rejoin = true;
    let made = alice
        .call(&SpaceCreate {
            space: enabled,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<SpaceCreated>(&made).unwrap();
    let mut adding = commit(&alice_id, enabled, 0, Generation(1), &[&bob_id], &[]);
    external_commit(&mut adding, 0);
    assert_eq!(refused(&alice.call(&adding).await), Outcome::PolicyDenied);
    let mut returned = commit(&alice_id, enabled, 0, Generation(1), &[], &[]);
    external_commit(&mut returned, 0);
    open_or_refusal::<SendAccepted>(&alice.call(&returned).await).unwrap();

    // Two members commit in the same epoch (path updates, which need no right): the broker
    // sequences one, and the other was framed in an epoch that has ended.
    let by_alice = commit(&alice_id, space, 1, Generation(1), &[], &[]);
    let by_bob = commit(&bob_id, space, 1, Generation(1), &[], &[]);
    let (a, b) = tokio::join!(alice.call(&by_alice), bob.call(&by_bob));
    let accepted = [&a, &b]
        .into_iter()
        .filter(|reply| reply.open::<SendAccepted>().is_ok())
        .count();
    assert_eq!(accepted, 1, "one commit per epoch");
    let stale = if a.open::<SendAccepted>().is_ok() {
        &b
    } else {
        &a
    };
    assert_eq!(refused(stale), Outcome::EpochStale);

    let carol_id = env.org.identity();
    let adding = commit(&alice_id, space, 2, Generation(1), &[&carol_id], &[]);
    let commit_seq = open_or_refusal::<SendAccepted>(&alice.call(&adding).await)
        .unwrap()
        .annotation
        .statement
        .seq
        .0;
    let added = &carol_id;
    let at_bob = items_through(&mut bob, commit_seq, WAIT).await;
    assert!(
        matches!(at_bob.last(), Some(Item::Message(Deliver { .. }))),
        "members get the commit, not the Welcome"
    );
    let mut newcomer = Client::connect(broker.addr, &env.ca, added).await;
    resume(&mut newcomer, space, 0).await;
    let first = items(&mut newcomer, 1, WAIT).await;
    let Some(Item::Welcome(WelcomeDeliver { welcome, .. })) = first.first() else {
        panic!("the added device's first item is its Welcome: {first:?}");
    };
    assert_eq!(welcome, &adding.welcome);

    let membership = rtk_proto_membership();
    let signed = header(&alice_id, space, &membership, b"commit");
    let framed_as_app = rtk_broker::wire::MembershipCommit {
        device_generation: 0,
        mls: mls_private(space, 3, 1, &signed.aad().unwrap(), b"commit"),
        header: signed,
        adds: Vec::new(),
        removes: Vec::new(),
        welcome: Vec::new(),
        rotation: None,
        consents: Vec::new(),
        permissions: Vec::new(),
        rests_on: None,
    };
    assert_eq!(
        refused(&alice.call(&framed_as_app).await),
        Outcome::HeaderMismatch,
        "a commit must be framed as an MLS commit"
    );

    let tree = std::process::Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "-p",
            "rtk-broker",
            "-e",
            "normal",
            "--depth",
            "1",
            "--prefix",
            "none",
            "--manifest-path",
        ])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        tree.status.success(),
        "{}",
        String::from_utf8_lossy(&tree.stderr)
    );
    let tree = String::from_utf8_lossy(&tree.stdout);
    assert!(tree.lines().any(|line| line.starts_with("rtk-broker ")));
    assert!(
        !tree
            .lines()
            .any(|line| line.starts_with("openmls") || line.starts_with("rtk-mls ")),
        "the broker has no direct MLS implementation dependency"
    );
    // The L3 service reuses rtk-links, which also provides endpoint-side MLS APIs. A
    // package graph includes those APIs even when the broker does not link or call them.
    // Inspect the actual executable to keep the key-schedule boundary checked.
    #[cfg(target_env = "msvc")]
    let symbols = {
        let map = std::fs::read(concat!(env!("OUT_DIR"), "/rtk-broker.map"))
            .expect("MSVC linker map for this broker build");
        String::from_utf8_lossy(&map)
            .split_ascii_whitespace()
            .filter_map(|word| rustc_demangle::try_demangle(word).ok())
            .map(|symbol| format!("{symbol:#}\n"))
            .collect::<String>()
    };
    #[cfg(not(target_env = "msvc"))]
    let symbols = {
        let symbols = std::process::Command::new("nm")
            .args(["--demangle", "--defined-only"])
            .arg(env!("CARGO_BIN_EXE_rtk-broker"))
            .output()
            .expect("binutils nm is required to inspect the broker's linked code");
        assert!(
            symbols.status.success(),
            "{}",
            String::from_utf8_lossy(&symbols.stderr)
        );
        String::from_utf8_lossy(&symbols.stdout).into_owned()
    };
    assert!(
        symbols.contains("rtk_broker::launch::") && symbols.contains("rtk_proto::"),
        "the test needs an unstripped broker executable"
    );
    assert!(
        !symbols.contains("openmls::schedule::")
            && !symbols.contains("openmls::group::")
            && !symbols.contains("rtk_mls::group::"),
        "the broker links no MLS group or key-schedule code"
    );

    alice.close().await;
    bob.close().await;
    newcomer.close().await;
    broker.stop().await;
}

/// A membership-class spec.
fn rtk_proto_membership() -> Spec {
    Spec {
        kind: rtk_types::Kind::Control,
        op_class: rtk_types::OpClass::Membership,
        ..Spec::text()
    }
}

async fn push_apns(env: Env) {
    use rtk_broker::PushDispatcher;
    let token = data_encoding::HEXLOWER.encode(&random16());
    let path = env.path("apns.token");
    private_file(&path, token.as_bytes());
    let mut fake = common::apns::ApnsFake::start(&env.cert, token).await;
    let apns = rtk_broker::Apns::new(
        path.clone(),
        "test.app",
        fake.network(env.ca.cert_der()),
        &fake.origin(),
    )
    .unwrap();
    let push = Arc::new(rtk_broker::ProviderPush::new(Some(apns), None));
    let broker = env
        .start(Start {
            push: Some(push.clone()),
            limits: Limits {
                wake_window_ms: 1,
                ..Limits::default()
            },
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    assert_eq!(
        refused(
            &member
                .call(&PushRegister {
                    platform: PushPlatform::Apns,
                    token: b"../not-a-token".to_vec()
                })
                .await
        ),
        Outcome::Malformed
    );
    let device_token = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&random16()));
    open_or_refusal::<Accepted>(
        &member
            .call(&PushRegister {
                platform: PushPlatform::Apns,
                token: device_token.as_bytes().to_vec(),
            })
            .await,
    )
    .unwrap();
    member.close().await;
    tokio::time::sleep(QUIET).await;
    let wake = Spec::text().wake(WakeLevel::Normal, [member_id.principal]);
    open_or_refusal::<SendAccepted>(
        &send(&mut owner, space, &wake, b"private message never in push").await,
    )
    .unwrap();
    let observed = fake.next().await;
    assert_eq!(observed.status, 200);
    assert_eq!(observed.path, format!("/3/device/{device_token}"));
    assert_eq!(
        observed.body,
        serde_json::json!({"aps":{"content-available":1},"broker":data_encoding::HEXLOWER.encode(broker.id.as_bytes())})
    );
    let ping = rtk_broker::PushPing {
        device: (member_id.principal, member_id.device),
        platform: PushPlatform::Apns,
        broker: broker.id,
        at: now(),
    };
    // Another owner registering and withdrawing the same local device ID
    // must leave the member's real provider registration intact.
    let other = (owner_id.principal, member_id.device);
    push.register(other, PushPlatform::Apns, device_token.as_bytes())
        .unwrap();
    push.withdraw(other, PushPlatform::Apns);
    private_file(&path, &[b'x'; 8193]);
    let reader = push.clone();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .unwrap()
            .block_on(async move {
                // A saturated Tokio blocking pool must not delay validation of a rotated file.
                let (started, running) = tokio::sync::oneshot::channel();
                let (release, blocked) = std::sync::mpsc::channel::<()>();
                let task = tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    let _ = blocked.recv();
                });
                running.await.unwrap();
                let result = tokio::time::timeout(WAIT, reader.ping(ping)).await;
                drop(release);
                task.await.unwrap();
                assert_eq!(result.unwrap(), Err(Outcome::Malformed));
            });
    })
    .join()
    .unwrap();
    let rotated = data_encoding::HEXLOWER.encode(&random16());
    fake.rotate(rotated.clone());
    private_file(&path, rotated.as_bytes());
    extra_reader(&path, true);
    assert_eq!(push.ping(ping).await, Err(Outcome::CapabilityAbsent));
    extra_reader(&path, false);
    assert_eq!(
        push.ping(ping).await,
        Ok(()),
        "credential rotation is read through its handle"
    );
    assert_eq!(fake.next().await.status, 200);
    private_file(&path, b"wrong provider token");
    assert_eq!(push.ping(ping).await, Err(Outcome::Malformed));
    private_file(&path, b"wrong-provider-token");
    assert_eq!(push.ping(ping).await, Err(Outcome::TargetUnavailable));
    assert_eq!(fake.next().await.status, 403);
    private_file(&path, rotated.as_bytes());
    fake.forget();
    assert_eq!(push.ping(ping).await, Err(Outcome::NotFound));
    assert_eq!(fake.next().await.status, 410);
    assert_eq!(
        push.ping(ping).await,
        Err(Outcome::CapabilityAbsent),
        "unregistered tokens are removed"
    );
    owner.close().await;
    broker.stop().await;
    fake.stop().await;
}

/// Spec 10 invariant 92: the endpoint reapplies consent after the broker opt-in lapses.
async fn expired_consent(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let manifest = ConsentManifest {
        principal: member_id.principal,
        version: 1,
        base_version: None,
        issued_at: now(),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Dispatch,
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
    open_or_refusal::<AuthorityAck>(
        &member
            .call(&ConsentFilterSubmit {
                version: 1,
                projection: consent_filter(&member_id, broker.id, manifest),
            })
            .await,
    )
    .unwrap();
    let mut request = Spec::request(EffectClass::E1);
    request.audience = Audience::Principals([member_id.principal].into());
    clock.advance(DurationMs::from_secs(60));
    assert_eq!(
        refused(&send(&mut owner, space, &request, b"filtered").await),
        Outcome::DeclinedByRecipientPolicy
    );
    clock.advance(DurationMs::from_hours(1));
    let sent: SendAccepted =
        open_or_refusal(&send(&mut owner, space, &request, b"endpoint decides").await).unwrap();
    let got = items_through(&mut member, sent.annotation.statement.seq.0, WAIT).await;
    assert_eq!(
        got.last().and_then(Item::body),
        Some(b"endpoint decides".to_vec())
    );
    owner.close().await;
    member.close().await;
    broker.stop().await;
}

async fn force_close_requests(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let worker_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut worker = Client::connect(broker.addr, &env.ca, &worker_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut worker]).await;
    let request = request_and_claim(&mut worker, space, EffectClass::E3).await;
    let before = worker
        .call(&attempt(
            &worker_id,
            space,
            request,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    open_or_refusal::<rtk_proto::AttemptAck>(&before).unwrap();
    let report = rtk_delivery::ForceCloseRecord {
        request,
        outstanding_cleanup: vec![],
        completed_late: Default::default(),
        unknown_attempts: Default::default(),
        at: now(),
    };
    let command = rtk_broker::request_control::ForceClose {
        space,
        record: report,
    };
    assert_eq!(refused(&worker.call(&command).await), Outcome::PolicyDenied);
    let first =
        open_or_refusal::<rtk_broker::request_control::ForceClosed>(&owner.call(&command).await)
            .unwrap();
    assert!(!first.acknowledgement.deduplicated);
    let second =
        open_or_refusal::<rtk_broker::request_control::ForceClosed>(&owner.call(&command).await)
            .unwrap();
    assert!(second.acknowledgement.deduplicated);
    assert_eq!(second.record, first.record);
    assert_eq!(
        second.acknowledgement.position,
        first.acknowledgement.position
    );
    assert_eq!(
        refused(
            &worker
                .call(&attempt(
                    &worker_id,
                    space,
                    request,
                    Generation(1),
                    EffectClass::E3
                ))
                .await
        ),
        Outcome::Fenced
    );
    let reclaim = Spec::claim(request, StateChange::Claim, Generation(2));
    assert_eq!(
        refused(
            &send(
                &mut worker,
                space,
                &reclaim,
                b"reclaim after operator close"
            )
            .await
        ),
        Outcome::Fenced
    );
    owner.close().await;
    worker.close().await;
}

/// §4.5: a member rotates its device key in a space with a commit carrying the rotation its
/// roster key signed over the new key, and its certificate naming the new key, signed by it.
/// A rotation another key signed, one of another device, and a certificate that changes more
/// than the key are refused; a valid rotation moves the member to the new key in the roster, so
/// the previous key no longer writes in the space and still reads it, to learn that its rotation
/// landed.
async fn key_rotation(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let next =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let certificate = |statement: rtk_proto::DeviceCertificate| {
        rtk_proto::Signed::sign(statement, &next).unwrap()
    };
    let named = rtk_proto::DeviceCertificate {
        device_key: next.verifying_key(),
        admitted_by: rtk_proto::Admitter::Device(alice_id.device),
        ..alice_id.certificate.statement.clone()
    };
    let rotating =
        |rotation: rtk_identity::DeviceKeyRotation,
         certificate: rtk_proto::Signed<rtk_proto::DeviceCertificate>| {
            let mut rotating = commit(&alice_id, space, 1, Generation(1), &[], &[]);
            rotating.rotation = Some(Box::new(rtk_broker::wire::KeyRotation {
                rotation,
                certificate,
            }));
            rotating
        };
    let sign = |device, old: &rtk_crypto::SigningKey| {
        rtk_identity::DeviceKeyRotation::sign(alice_id.principal, device, old, &next, now())
            .unwrap()
    };
    let own = sign(alice_id.device, &alice_id.key);
    for (rotation, certificate, refusal) in [
        (
            sign(alice_id.device, &bob_id.key),
            certificate(named.clone()),
            Outcome::Malformed,
        ),
        (
            sign(bob_id.device, &alice_id.key),
            certificate(named.clone()),
            Outcome::Malformed,
        ),
        (
            own.clone(),
            certificate(rtk_proto::DeviceCertificate {
                client_class: rtk_types::ClientClass::HostTrusting,
                ..named.clone()
            }),
            Outcome::Malformed,
        ),
        (
            own.clone(),
            rtk_proto::Signed::sign(named.clone(), &alice_id.key).unwrap(),
            Outcome::SignatureInvalid,
        ),
    ] {
        assert_eq!(
            refused(&alice.call(&rotating(rotation, certificate)).await),
            refusal
        );
    }
    let rotated = open_or_refusal::<SendAccepted>(
        &alice.call(&rotating(own, certificate(named.clone()))).await,
    )
    .unwrap()
    .annotation
    .statement
    .seq
    .0;
    assert_eq!(
        items_through(&mut bob, rotated, WAIT)
            .await
            .last()
            .map(Item::seq),
        Some(rotated)
    );
    assert_eq!(
        refused(
            &alice
                .call(&message(
                    &alice_id,
                    space,
                    2,
                    &Spec::text(),
                    b"with the old key"
                ))
                .await
        ),
        Outcome::NotFound
    );
    resume(&mut alice, space, added).await;
    assert_eq!(
        items_through(&mut alice, rotated, WAIT)
            .await
            .last()
            .map(Item::seq),
        Some(rotated)
    );
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// PRD §17.3 I-2: an authentic event is stored before it is acknowledged, waits for the device that
/// registered through a restart, and is gone once that device has sealed it. The secret outlives
/// the restart too, though it is stored nowhere, and a removed registration takes nothing.
async fn closed_ingest(env: Env) {
    ingest_in(env, Ingest::Closed).await;
}

async fn host_ingest(env: Env) {
    ingest_in(env, Ingest::Served).await;
}

/// PRD §17.3 "Key rotation". A backup knows the secret of its own time. Whoever knows a later one
/// is refused, also after the next rotation, which must not make the lost secret again: whoever
/// has the seed and the count of rotations could have made it too.
async fn restored_ingest(env: Env) {
    ingest_in(env, Ingest::Restored).await;
}
#[derive(PartialEq)]
enum Ingest {
    Served,
    Closed,
    Restored,
}

async fn ingest_in(env: Env, course: Ingest) {
    use rtk_broker::wire::{
        IngestHook, IngestHookAction as Action, IngestHookStatus, WebhookRemove, WebhookRemoved,
    };
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut policy = with_reader(owner_id.principal, member_id.principal);
    policy
        .roles
        .get_mut("owner")
        .unwrap()
        .insert(right("webhook:register:ingest"));
    let (space, _) = space_with_policy(&mut owner, policy, &mut [&mut member]).await;
    let id = rtk_types::RegistrationId::from_bytes(random16());
    let ask = |action| IngestHook { space, action };
    let declaration = |registration| {
        ask(Action::Declare {
            registration,
            sender: rtk_webhooks::ingest::Sender::from_capability(
                "rtk.cap.webhook.ingest.standard-webhooks-v1/1",
            )
            .unwrap(),
            origin: "https://localhost".into(),
            key: None,
            expires: now().saturating_add(DurationMs::from_hours(1)),
            published: None,
        })
    };
    let declare = declaration(id);
    assert_eq!(refused(&member.call(&declare).await), Outcome::PolicyDenied);
    let declared = open_or_refusal::<IngestHookStatus>(&owner.call(&declare).await).unwrap();
    let secret = declared.secret.expect("shown when it is made");
    let inspected =
        open_or_refusal::<IngestHookStatus>(&owner.call(&ask(Action::Inspect(id))).await).unwrap();
    assert_eq!(inspected.secret, None);

    let path = format!("/ratatoskr-ingest/{id}");
    let event = |secret: &str, id: &str, body: &str| {
        let key = data_encoding::BASE64
            .decode(&secret.as_bytes()[6..])
            .unwrap();
        let at = (now().as_millis() / 1000).to_string();
        let tag = rtk_crypto::hmac_sha256(&key, format!("{id}.{at}.{body}").as_bytes());
        [
            ("webhook-id", id.to_owned()),
            ("webhook-timestamp", at),
            (
                "webhook-signature",
                format!("v1,{}", data_encoding::BASE64.encode(&tag)),
            ),
        ]
    };
    let https = Https::new(broker.addr, &env.ca);
    let post = async |https: &Https, headers: &[(&str, String)], body: &str| {
        https
            .request("POST", &path, body.as_bytes().to_vec(), headers)
            .await
            .status
    };
    let first = event(&secret, "evt-1", "the pump stopped");
    assert_eq!(post(&https, &first, "the pump stopped").await, 200);
    assert_eq!(post(&https, &first, "the pump exploded").await, 401);
    // What waits is the registering device's alone.
    assert_eq!(
        refused(&member.call(&ask(Action::Take(id))).await),
        Outcome::NotFound
    );
    broker.stop().await;
    owner.abort();
    member.abort();

    let rotate = async |owner: &mut Client| {
        open_or_refusal::<IngestHookStatus>(
            &owner
                .call(&ask(Action::Rotate {
                    registration: id,
                    key: None,
                }))
                .await,
        )
        .unwrap()
        .secret
        .unwrap()
    };
    if course == Ingest::Restored {
        let backup = older_primary(&env).await;
        let broker = env.start(Start::default()).await;
        let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
        let lost = rotate(&mut owner).await;
        owner.close().await;
        broker.stop().await;

        let broker = env
            .start_with(&backup, env.seed, Start::default(), None)
            .await;
        let https = Https::new(broker.addr, &env.ca);
        let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
        let body = "running again";
        assert_eq!(
            post(&https, &event(&secret, "evt-2", body), body).await,
            200
        );
        assert_eq!(post(&https, &event(&lost, "evt-3", body), body).await, 401);
        let made = rotate(&mut owner).await;
        assert_ne!(made, lost);
        for (secret, id, status) in [
            (&made, "evt-4", 200),
            (&secret, "evt-5", 200),
            (&lost, "evt-6", 401),
        ] {
            assert_eq!(post(&https, &event(secret, id, body), body).await, status);
        }
        owner.close().await;
        broker.stop().await;
        return;
    }
    if course == Ingest::Closed {
        let backup = older_primary(&env).await;
        let broker = env.start(Start::default()).await;
        let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
        let lost = send_text(&mut owner, space, 1, b"lost")
            .await
            .annotation
            .statement
            .seq;
        let sent = send_text(&mut owner, space, 1, b"deleted").await;
        delete_message(&mut owner, &sent).await;
        owner.close().await;
        broker.stop().await;
        let other = rtk_types::RegistrationId::from_bytes(random16());
        let next = event(&secret, "evt-2", "running again");
        for restart in [false, true] {
            let broker = env
                .start_with(&backup, env.seed, Start::default(), None)
                .await;
            assert_eq!(broker.report.closed_spaces, [(space, lost)]);
            let https = Https::new(broker.addr, &env.ca);
            let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
            if !restart {
                assert_eq!(post(&https, &first, "the pump stopped").await, 200);
                assert_eq!(
                    refused(&owner.call(&declaration(other)).await),
                    Outcome::BrokerRecordRegressed
                );
                let taken =
                    open_or_refusal::<IngestHookStatus>(&owner.call(&ask(Action::Take(id))).await)
                        .unwrap()
                        .event
                        .unwrap();
                assert_eq!(taken.body, b"the pump stopped");
                open_or_refusal::<IngestHookStatus>(
                    &owner
                        .call(&ask(Action::Sealed {
                            registration: id,
                            event: taken.key,
                        }))
                        .await,
                )
                .unwrap();
            }
            let binding = owner.call(&ask(Action::Inspect(other))).await;
            let status = post(&https, &next, "running again").await;
            let empty =
                open_or_refusal::<IngestHookStatus>(&owner.call(&ask(Action::Take(id))).await)
                    .unwrap();
            assert_eq!((status, empty.event.is_none()), (503, true));
            assert_eq!(refused(&binding), Outcome::NotFound);
            owner.close().await;
            broker.stop().await;
        }
        return;
    }

    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    assert_eq!(post(&https, &first, "the pump stopped").await, 200, "again");
    let next = event(&secret, "evt-2", "running again");
    assert_eq!(post(&https, &next, "running again").await, 200);
    for expected in ["the pump stopped", "running again"] {
        let mut taken = Vec::new();
        for _ in 0..2 {
            let status =
                open_or_refusal::<IngestHookStatus>(&owner.call(&ask(Action::Take(id))).await)
                    .unwrap();
            taken.push(status.event.expect("it stays until it is sealed"));
        }
        assert_eq!(taken[0].body, expected.as_bytes());
        assert_eq!(taken[0].key, taken[1].key);
        open_or_refusal::<IngestHookStatus>(
            &owner
                .call(&ask(Action::Sealed {
                    registration: id,
                    event: taken[0].key,
                }))
                .await,
        )
        .unwrap();
    }
    let empty =
        open_or_refusal::<IngestHookStatus>(&owner.call(&ask(Action::Take(id))).await).unwrap();
    assert!(empty.event.is_none());
    let rotated = rotate(&mut owner).await;
    assert_ne!(rotated, secret);
    for (secret, id) in [(&rotated, "evt-3"), (&secret, "evt-4")] {
        assert_eq!(post(&https, &event(secret, id, "both"), "both").await, 200);
    }

    open_or_refusal::<WebhookRemoved>(
        &owner
            .call(&WebhookRemove {
                space,
                registration: id,
            })
            .await,
    )
    .unwrap();
    let late = event(&rotated, "evt-5", "too late");
    assert_eq!(post(&https, &late, "too late").await, 404);
    owner.close().await;
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    assert_eq!(post(&https, &late, "too late").await, 404);
    broker.stop().await;
}

async fn exports(env: Env) {
    use rtk_proto::{
        AttemptAck, AttemptAppend, AttemptEvent, DisclosureIntent, DisclosurePath, DisclosureState,
        EvidenceEvent, OutcomeRecord, OutcomeStatus, Signed,
    };
    use rtk_retention::audit::{AuditKind, AuditSubject};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut client]).await;
    let mut expected = 0;
    for (class, path, status, state, exported) in [
        (
            EffectClass::E3,
            DisclosurePath::Webhook,
            OutcomeStatus::FailedDefinite,
            DisclosureState::Rejected,
            false,
        ),
        (
            EffectClass::E3,
            DisclosurePath::Webhook,
            OutcomeStatus::Unknown,
            DisclosureState::Possible,
            false,
        ),
        (
            EffectClass::E3,
            DisclosurePath::Projection,
            OutcomeStatus::Done,
            DisclosureState::Acknowledged,
            false,
        ),
        (
            EffectClass::E3,
            DisclosurePath::Webhook,
            OutcomeStatus::Done,
            DisclosureState::Acknowledged,
            true,
        ),
        (
            EffectClass::E3,
            DisclosurePath::Bridge("mirror".into()),
            OutcomeStatus::Done,
            DisclosureState::Acknowledged,
            true,
        ),
        (
            EffectClass::E2,
            DisclosurePath::Webhook,
            OutcomeStatus::Done,
            DisclosureState::Acknowledged,
            true,
        ),
    ] {
        let request = request_and_claim(&mut client, space, class).await;
        let mut append = attempt(&id, space, request, Generation(1), class);
        let EvidenceEvent::Attempt(a) = &append.event else {
            unreachable!()
        };
        let mut record = a.record().statement.clone();
        let ledger_id = rtk_proto::LedgerId::from_bytes(random16());
        record.disclosure_ref = Some(ledger_id);
        let intent = DisclosureIntent {
            webhook: None,
            ledger_id,
            attempt_id: record.attempt_id,
            space,
            object: rtk_proto::DisclosedObject::Space,
            recipient_class: if matches!(path, DisclosurePath::Bridge(_)) {
                rtk_proto::RecipientClass::NamedPlatform
            } else {
                rtk_proto::RecipientClass::NamedSink
            },
            path,
            host_operated: false,
            actor: id.device,
            time: record.time,
            expiry: None,
        };
        append.event = EvidenceEvent::Attempt(Box::new(
            AttemptEvent::new(
                Signed::sign(record.clone(), &id.key).unwrap(),
                Some(Signed::sign(intent, &id.key).unwrap()),
                Default::default(),
            )
            .unwrap(),
        ));
        open_or_refusal::<AttemptAck>(&client.call(&append).await).unwrap();
        let count = |events: Vec<rtk_retention::audit::AuditEvent>| {
            events
                .iter()
                .filter(|e| {
                    e.kind == AuditKind::Declassified
                        && e.actor == Some(id.device)
                        && e.subject == AuditSubject::Space(space)
                })
                .count()
        };
        assert_eq!(count(broker.audited(space).await), expected);
        let (signer, generation) = if class == EffectClass::E2 {
            clock.advance(DurationMs::from_millis(
                Limits::default().claim_lease_ms + 1,
            ));
            let claim = Spec::claim(request, StateChange::Claim, Generation(2));
            open_or_refusal::<SendAccepted>(&send(&mut owner, space, &claim, b"lookup").await)
                .unwrap();
            (&mut owner, Generation(2))
        } else {
            (&mut client, Generation(1))
        };
        let outcome = OutcomeRecord {
            attempt_id: record.attempt_id,
            effect_id: record.effect_id,
            request_id: request,
            claim_generation: generation,
            executor: signer.id.device,
            time: now(),
            status,
            details_seq: Some(Seq(1)),
            disclosure_state: Some(state),
        };
        let result = AttemptAppend {
            approvals_through: None,
            space,
            event: EvidenceEvent::Outcome(Signed::sign(outcome, &signer.id.key).unwrap()),
        };
        for _ in 0..2 {
            open_or_refusal::<AttemptAck>(&signer.call(&result).await).unwrap();
        }
        expected += usize::from(exported);
        assert_eq!(count(broker.audited(space).await), expected);
    }
    owner.close().await;
    client.close().await;
    broker.stop().await;
    let restarted = env
        .start(Start {
            clock: Some(clock),
            ..Start::default()
        })
        .await;
    let audit = restarted.audited(space).await;
    let exports: Vec<_> = audit
        .iter()
        .filter(|e| e.kind == AuditKind::Declassified)
        .collect();
    assert_eq!(exports.len(), expected);
    assert!(exports.iter().all(|e| e.actor == Some(id.device)));
    restarted.stop().await;
}

/// Write an empty entry under `key` beside what the broker keeps of `space`.
async fn keep_state(
    primary: &impl rtk_store::JournalApplier,
    space: SpaceId,
    key: rtk_proto::DedupKey,
) {
    use rtk_store::{ApplyTxn, JournalKind};
    let scope = rtk_proto::Scope::Space(space);
    let mut tx = primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await
        .unwrap();
    tx.put(key, Vec::new()).await.unwrap();
    tx.commit().await.unwrap();
}

/// §10.2 and §20.1. The same authorized caller can resolve an ordinary unknown,
/// but a missing attempt or an earlier decision changes what the journal requires.
async fn reconcile_evidence(env: Env) {
    use rtk_proto::{
        AttemptAck, AttemptAppend, CeremonyChannel, CeremonyClass, CeremonyConfirmation,
        CeremonyDecision, EvidenceEvent, Proposal, ReconciliationCeremony, ReconciliationRecord,
        Resolution, Signed,
    };
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let request = request_and_claim(&mut owner, space, EffectClass::E3).await;
    let append = attempt(&id, space, request, Generation(1), EffectClass::E3);
    let EvidenceEvent::Attempt(a) = &append.event else {
        unreachable!()
    };
    let attempt_id = a.record().statement.attempt_id;
    let time = now();
    let token = ReconciliationRecord {
        attempt_id,
        request_id: request,
        effect_id: a.record().statement.effect_id,
        resolution: Resolution::Abandoned,
        reconciler: id.device,
        time,
        next_attempt_epoch: None,
        ceremony: None,
    };
    let submit = async |client: &mut Client, record: ReconciliationRecord| {
        let event = EvidenceEvent::Reconciliation(Signed::sign(record, &id.key).unwrap());
        open_or_refusal::<AttemptAck>(
            &client
                .call(&AttemptAppend {
                    space,
                    event,
                    approvals_through: None,
                })
                .await,
        )
    };
    assert_eq!(
        submit(&mut owner, token.clone()).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    open_or_refusal::<AttemptAck>(&owner.call(&append).await).unwrap();

    let confirm_record =
        |record: &ReconciliationRecord, previous: Option<Resolution>, on: &Identity| {
            let proposal = Proposal {
                id: rtk_types::ProposalId::from_bytes(random16()),
                class: CeremonyClass::AcknowledgeEvidenceGap,
                principal: id.principal,
                created_at: time,
                expiry: time.saturating_add(DurationMs::from_hours(1)),
                decision: Vec::new(),
            };
            let text = rtk_proto::GapResolution {
                destination: None,
                space,
                request: record.request_id,
                attempt: (record.attempt_id != rtk_types::AttemptId::from_bytes([0; 16]))
                    .then_some(record.attempt_id),
                resolution: Resolution::ConfirmedDone,
                previous,
            }
            .render(proposal.id, proposal.expiry);
            let confirmation = Signed::sign(
                CeremonyConfirmation {
                    proposal: proposal.id,
                    class: proposal.class,
                    decision: CeremonyDecision::Confirm,
                    channel: CeremonyChannel::SeparateDevice,
                    device: on.device,
                    confirmed_at: time,
                    rendered: rtk_proto::rendered_digest(&proposal, &text).unwrap(),
                },
                &on.key,
            )
            .unwrap();
            ReconciliationRecord {
                resolution: Resolution::ConfirmedDone,
                ceremony: Some(Box::new(ReconciliationCeremony {
                    destination: None,
                    // The declaration is opaque at this tier. SDK tests verify its signer.
                    posture: Some(vec![1].into()),
                    created_at: time,
                    expiry: proposal.expiry,
                    confirmation,
                    previous,
                })),
                ..record.clone()
            }
        };
    let confirm = |previous, on: &Identity| confirm_record(&token, previous, on);
    let concurrent = confirm(None, &id);
    let ack = submit(&mut owner, token.clone()).await.unwrap();
    assert!(ack.reconciliation.is_some());
    assert!(
        submit(&mut owner, token.clone())
            .await
            .unwrap()
            .deduplicated
    );
    assert_eq!(
        submit(&mut owner, concurrent).await.unwrap_err(),
        Outcome::PolicyInputStale
    );
    // The person confirms on a separate device, which is not in the space. The broker takes its
    // key from the log, so it must be named there as theirs.
    let phone = env.org.device_of(id.principal);
    let confirmed = confirm(Some(Resolution::Abandoned), &phone);
    assert_eq!(
        submit(&mut owner, confirmed.clone()).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    let publication = env.org.sign_kt(rtk_broker::wire::KtPublication {
        org: env.org.id,
        entry: kt_entry_of(
            id.principal,
            &id.credential,
            &[&id.certificate, &phone.certificate],
        ),
        previous: None,
        journal: 0,
        issued_at: now(),
    });
    let publish = rtk_broker::wire::KtPublish { publication };
    open_or_refusal::<rtk_broker::wire::KtPublished>(&owner.call(&publish).await).unwrap();
    let mut missing = confirmed.clone();
    missing.ceremony.as_mut().unwrap().posture = None;
    assert_eq!(
        submit(&mut owner, missing).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    let foreign = confirm(Some(Resolution::Abandoned), &member.id);
    assert_eq!(
        submit(&mut owner, foreign).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    let mut missing = confirmed.clone();
    missing.ceremony.as_mut().unwrap().posture = None;
    assert_eq!(
        submit(&mut owner, missing).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    let mut changed = confirmed.clone();
    changed.resolution = Resolution::Abandoned;
    assert_eq!(
        submit(&mut owner, changed).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    assert!(
        submit(&mut owner, confirmed)
            .await
            .unwrap()
            .reconciliation
            .is_some()
    );
    // A proposal about a missing attempt is current only until the first append.
    for (attempt_first, missing_after_restore) in [(false, false), (true, true), (true, false)] {
        let request = request_and_claim(&mut owner, space, EffectClass::E3).await;
        let first = attempt(&id, space, request, Generation(1), EffectClass::E3);
        let EvidenceEvent::Attempt(event) = &first.event else {
            unreachable!()
        };
        let record = ReconciliationRecord {
            attempt_id: rtk_types::AttemptId::from_bytes(if missing_after_restore {
                random16()
            } else {
                [0; 16]
            }),
            request_id: request,
            effect_id: event.record().statement.effect_id,
            ..token.clone()
        };
        let decision = confirm_record(&record, None, &phone);
        if attempt_first {
            open_or_refusal::<AttemptAck>(&owner.call(&first).await).unwrap();
        }
        let answer = submit(&mut owner, decision).await;
        if attempt_first && !missing_after_restore {
            assert_eq!(answer.unwrap_err(), Outcome::PolicyInputStale);
        } else {
            assert!(answer.unwrap().reconciliation.is_some());
        }
    }

    let mut reversal = token;
    reversal.time = time.saturating_add(DurationMs::from_secs(1));
    assert_eq!(
        submit(&mut owner, reversal).await.unwrap_err(),
        Outcome::PolicyDenied
    );

    // §10.2. Whoever decides about the first of two attempts has not seen the second, which may
    // have gone out under the same outside key.
    let repeated = request_and_claim(&mut owner, space, EffectClass::E3).await;
    let mut decisions = Vec::new();
    for _ in 0..2 {
        let append = attempt(&id, space, repeated, Generation(1), EffectClass::E3);
        let EvidenceEvent::Attempt(a) = &append.event else {
            unreachable!()
        };
        decisions.push(ReconciliationRecord {
            attempt_id: a.record().statement.attempt_id,
            request_id: repeated,
            effect_id: a.record().statement.effect_id,
            resolution: Resolution::ConfirmedNotDone,
            reconciler: id.device,
            time: now(),
            next_attempt_epoch: Some(1),
            ceremony: None,
        });
        open_or_refusal::<AttemptAck>(&owner.call(&append).await).unwrap();
    }
    let latest = decisions.pop().unwrap();
    assert_eq!(
        submit(&mut owner, decisions.pop().unwrap())
            .await
            .unwrap_err(),
        Outcome::PolicyInputStale
    );
    submit(&mut owner, latest).await.unwrap();

    // A broker before this one kept under the request that its effect needs no more decisions.
    let earlier = request_and_claim(&mut owner, space, EffectClass::E3).await;
    let append = attempt(&id, space, earlier, Generation(1), EffectClass::E3);
    let EvidenceEvent::Attempt(a) = &append.event else {
        unreachable!()
    };
    open_or_refusal::<AttemptAck>(&owner.call(&append).await).unwrap();
    let mut kept = Vec::new();
    rtk_codec::write_bytes(&mut kept, b"reconciliation-ended");
    rtk_codec::write_bytes(&mut kept, earlier.as_bytes());
    let kept = rtk_proto::DedupKey(rtk_crypto::sha256(&kept));
    let stores = Stores::main(&env);
    match env.backend {
        Backend::Sqlite => {
            let primary = rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
            keep_state(&primary, space, kept).await;
        }
        Backend::Postgres => {
            let pool = env.pg.as_ref().unwrap().pool(&stores.primary, 2);
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool)
                .await
                .unwrap();
            keep_state(&primary, space, kept).await;
        }
    }
    let record = ReconciliationRecord {
        attempt_id: a.record().statement.attempt_id,
        request_id: earlier,
        effect_id: a.record().statement.effect_id,
        resolution: Resolution::ConfirmedNotDone,
        reconciler: id.device,
        time: now(),
        next_attempt_epoch: Some(1),
        ceremony: None,
    };
    assert_eq!(
        submit(&mut owner, record).await.unwrap_err(),
        Outcome::PolicyDenied
    );
    member.close().await;
    owner.close().await;
    broker.stop().await;
}

/// PRD §17.3. Reopen a store whose expired ingest index still names a
/// registration whose row cannot be decoded. Startup must report the skipped cleanup.
async fn ingest_cleanup(env: Env) {
    let config = write_config(&env, &env.path("ingest-recovery"), "");
    let broker = Process::spawn(&config, None, false).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    owner.close().await;
    broker.stop().await;
    let registration = rtk_types::RegistrationId::from_bytes(random16());
    let expired = std::collections::BTreeMap::from([(
        registration,
        (id.principal, rtk_types::Timestamp::UNIX_EPOCH),
    )]);
    for (label, suffix, value) in [
        (
            "ingest-hook-index",
            &[][..],
            rtk_codec::to_vec(&expired).unwrap(),
        ),
        ("ingest-hook", registration.as_bytes().as_slice(), vec![0]),
    ] {
        let mut key = Vec::new();
        rtk_codec::write_bytes(&mut key, label.as_bytes());
        rtk_codec::write_bytes(&mut key, suffix);
        env.execute(
            Db::Primary,
            "INSERT INTO registers(space_id,key,value) VALUES($1,$2,$3)",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Bytes(rtk_crypto::sha256(&key).to_vec()),
                SqlParam::Bytes(value),
            ],
        )
        .await;
    }
    let logs = env.path("ingest-logs");
    let run = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-broker"))
        .env("RTK_LOG_DIRECTORY", &logs)
        .arg("--parent-stdin")
        .arg(config)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    assert!(
        rtk_crypto::log::read(rtk_crypto::log::PRIVATE, &logs, Default::default())
            .unwrap()
            .iter()
            .any(|row| row["file"] == "crates/rtk-broker/src/ingest_hook.rs"
                && row["level"] == "warn"
                && row["fields"]["registration"] == registration.to_string())
    );
}
