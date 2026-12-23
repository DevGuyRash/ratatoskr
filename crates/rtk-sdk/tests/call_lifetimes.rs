//! Who may be in a call, for how long, and who hears of it (PRD §6.14, §4.3, §7.7, §11, §12.1),
//! through the endpoint's public API: every rule that ends or changes a call is applied at its
//! sequenced position, so every member holds the same call afterwards.
#![cfg(all(unix, feature = "calls"))]
mod common;
use common::{Member, WAIT, eventually};
#[path = "common/calls.rs"]
mod fixture;
use fixture::{Guest, Team, confirm_recording, start_command};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_sdk::{
    Endpoint, InboxState,
    calls::{CallCommand, CallStanding, SERVING_ANSWER},
};
use rtk_types::{
    DurationMs, Generation, HasOutcome, MessageRef, Outcome, SpaceId, Timestamp, WakeLevel,
};
use std::sync::Arc;

/// A clock the test drives, in the past throughout: OpenMLS compares a leaf's lifetime with the
/// host's own clock too.
fn driven() -> Arc<ManualClock> {
    let now = SystemClock.now().as_millis();
    Arc::new(ManualClock::new(Timestamp::from_millis(now - 3_600_000)))
}
async fn in_call(endpoint: &Endpoint, message: MessageRef, who: &Member) -> bool {
    endpoint
        .call_session(message)
        .await
        .unwrap()
        .call
        .participants()
        .contains_key(&who.device)
}
async fn active(endpoint: &Endpoint, message: MessageRef) -> bool {
    let session = endpoint.call_session(message).await.unwrap();
    session.call.is_active()
}
/// Everyone has applied the whole log, nobody was contradicted by a disagreement, and all hold the
/// same call.
async fn agree(t: &Team, guests: &[&Guest], message: MessageRef) {
    let tip = t.tip().await;
    let members: Vec<&Member> = [&t.a, &t.b]
        .into_iter()
        .chain(guests.iter().map(|guest| &guest.member))
        .collect();
    let mut held = Vec::new();
    for member in members {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(t.space).await.unwrap().cursor >= tip
        })
        .await;
        assert!(!t.contradicted(member).await);
        let state = member.endpoint.call_session(message).await.unwrap();
        held.push(
            rtk_codec::to_vec(&(&state.call, &state.muted, &state.recordings, state.checked))
                .unwrap(),
        );
    }
    assert!(held.windows(2).all(|pair| pair[0] == pair[1]), "same call");
}
async fn knows_right(guest: &Guest, space: SpaceId, right: &str) {
    let right = rtk_policy::Right::new(right).unwrap();
    eventually(&guest.member.endpoint, || async {
        guest
            .member
            .endpoint
            .authority_view(space, guest.member.principal)
            .await
            .is_ok_and(|view| view.rights.contains(&right))
    })
    .await;
}

/// The starter's daemon runs the forwarder. Once its device is out of the space nobody serves the
/// call, so the commit that removes it ends the call everywhere and the others may start another.
#[tokio::test]
async fn removing_the_starter_ends_its_call_for_everyone() {
    let t = Team::new().await;
    t.rights(t.b.principal, true, true).await;
    let c = t.admit(15003, &[]).await;
    t.rights(c.member.principal, true, true).await;
    let id =
        t.b.endpoint
            .call_command(t.space, t.thread, start_command())
            .await
            .unwrap();
    t.bc.wait_accepted(id, WAIT).await.unwrap();
    let message = t.b.endpoint.sent_ref(id).await.unwrap();
    let endpoint = &c.member.endpoint;
    eventually(endpoint, || async {
        endpoint.call_session(message).await.is_ok()
    })
    .await;
    let join = t.join_command(&c.member, message).await;
    t.command(&c.member, &c.client, join).await;
    let removal =
        t.a.endpoint
            .remove_device(t.space, t.b.device)
            .await
            .unwrap();
    t.ac.wait_accepted(removal, WAIT).await.unwrap();
    for endpoint in [&t.a.endpoint, endpoint] {
        eventually(endpoint, || async { !active(endpoint, message).await }).await;
        assert!(!in_call(endpoint, message, &c.member).await);
    }
    // C holds call:start and no more: the space is free for its call.
    let id = endpoint
        .call_command(t.space, t.thread, start_command())
        .await
        .unwrap();
    c.client.wait_accepted(id, WAIT).await.unwrap();
    c.close().await;
    t.close().await;
}

/// A role that conferred `call:join` runs out during the call. The device is told to stop by its
/// own clock at once, and the next commit or call control takes it out of the call for everyone.
#[tokio::test]
async fn a_right_that_runs_out_ends_the_participation_it_allowed() {
    let clock = driven();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let message = t.start().await;
    let role = rtk_sdk::RoleWrite {
        role: "guest-speaker".into(),
        expected: Generation(0),
        rights: [rtk_policy::Right::new("call:join").unwrap()].into(),
        constraints: Default::default(),
        holders: [t.b.principal].into(),
        parents: vec![],
        expires: Some(t.pki.now().saturating_add(DurationMs::from_secs(30))),
        reason: "half a minute".into(),
        stop: Default::default(),
    };
    let id =
        t.a.endpoint
            .write_role(t.space, role, rtk_sdk::RoleMutation::Create)
            .await
            .unwrap();
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    t.settled().await;
    for member in [(&t.a, &t.ac), (&t.b, &t.bc)] {
        let join = t.join_command(member.0, message).await;
        t.command(member.0, member.1, join).await;
    }
    let standing = || async { t.b.endpoint.call_standing(message).await.unwrap() };
    assert_eq!(standing().await, CallStanding::Speaking);
    assert!(!t.a.endpoint.call_needs_serving(message).await.unwrap());
    clock.advance(DurationMs::from_secs(31));
    assert_eq!(standing().await, CallStanding::Out(Outcome::PolicyDenied));
    // Nothing sequenced says so yet; the starter has something to state.
    assert!(in_call(&t.a.endpoint, message, &t.b).await);
    assert!(t.a.endpoint.call_needs_serving(message).await.unwrap());
    let serving = CallCommand::Serving {
        announcement: message,
    };
    t.command(&t.a, &t.ac, serving).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        assert!(!in_call(endpoint, message, &t.b).await);
        assert!(in_call(endpoint, message, &t.a).await);
    }
    assert!(!t.a.endpoint.call_needs_serving(message).await.unwrap());
    agree(&t, &[], message).await;
    t.close().await;
}

/// The same at a commit, and the newcomer it admits is handed the call without the lapsed
/// participant: a different answer anywhere would contradict somebody.
#[tokio::test]
async fn a_commit_settles_rights_that_ran_out_before_it() {
    let clock = driven();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let message = t.start().await;
    let role = rtk_sdk::RoleWrite {
        role: "guest-speaker".into(),
        expected: Generation(0),
        rights: [rtk_policy::Right::new("call:join").unwrap()].into(),
        constraints: Default::default(),
        holders: [t.b.principal].into(),
        parents: vec![],
        expires: Some(t.pki.now().saturating_add(DurationMs::from_secs(30))),
        reason: "half a minute".into(),
        stop: Default::default(),
    };
    let id =
        t.a.endpoint
            .write_role(t.space, role, rtk_sdk::RoleMutation::Create)
            .await
            .unwrap();
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    t.settled().await;
    let join = t.join_command(&t.b, message).await;
    t.command(&t.b, &t.bc, join).await;
    clock.advance(DurationMs::from_secs(60));
    let c = t.admit(15003, &[]).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint, &c.member.endpoint] {
        assert!(!in_call(endpoint, message, &t.b).await);
    }
    assert_eq!(
        t.b.endpoint
            .call_epoch_keys(message)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    agree(&t, &[&c], message).await;
    c.close().await;
    t.close().await;
}

/// A starter that no longer answers loses its call: whoever takes part or could start another asks,
/// and ends the call once the question stood unanswered for long enough in sequenced time. A
/// starter that answers keeps it.
#[tokio::test]
async fn a_starter_that_does_not_answer_loses_its_call() {
    let clock = driven();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let message = t.start().await;
    let check = CallCommand::Check {
        announcement: message,
    };
    let end = CallCommand::End {
        announcement: message,
    };
    let serving = CallCommand::Serving {
        announcement: message,
    };
    // Membership alone asks nothing.
    t.raw(&t.b, &t.bc, check.clone(), Outcome::PolicyDenied)
        .await;
    t.rights(t.b.principal, true, false).await;
    t.raw(&t.b, &t.bc, serving.clone(), Outcome::PolicyDenied)
        .await;
    t.command(&t.b, &t.bc, check.clone()).await;
    // Asking again does not restart the wait, and the end is not to be had before it is over.
    clock.advance(DurationMs::from_secs(10));
    t.raw(&t.b, &t.bc, check.clone(), Outcome::CasConflict)
        .await;
    t.raw(&t.b, &t.bc, end.clone(), Outcome::PolicyDenied).await;
    // The starter answers, however late the question is: the call is served.
    clock.advance(SERVING_ANSWER);
    assert!(t.a.endpoint.call_needs_serving(message).await.unwrap());
    t.command(&t.a, &t.ac, serving).await;
    t.raw(&t.b, &t.bc, end.clone(), Outcome::PolicyDenied).await;
    // Asked again, it stays silent.
    t.command(&t.b, &t.bc, check).await;
    let c = t.admit(15003, &[]).await;
    agree(&t, &[&c], message).await;
    clock.advance(SERVING_ANSWER);
    t.command(&t.b, &t.bc, end).await;
    agree(&t, &[&c], message).await;
    assert!(!active(&c.member.endpoint, message).await);
    let id =
        t.b.endpoint
            .call_command(t.space, t.thread, start_command())
            .await
            .unwrap();
    t.bc.wait_accepted(id, WAIT).await.unwrap();
    c.close().await;
    t.close().await;
}

/// The pre-send rule holds a member's voice as it holds its messages, while its leaving and its
/// answers for the call it serves, which carry nothing of its own, still reach the others.
#[tokio::test]
async fn an_unconfirmed_audience_holds_the_voice_and_not_the_leaving() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    let join = t.join_command(&t.b, message).await;
    t.command(&t.b, &t.bc, join).await;
    let standing = || async { t.b.endpoint.call_standing(message).await.unwrap() };
    assert_eq!(standing().await, CallStanding::Speaking);
    let c = t.admit_unconfirmed(15003, &[]).await;
    let epoch = t.a.endpoint.space_info(t.space).await.unwrap().epoch;
    eventually(&t.b.endpoint, || async {
        t.b.endpoint.space_info(t.space).await.unwrap().epoch == epoch
    })
    .await;
    let proposal =
        t.b.endpoint
            .membership_changes(t.space)
            .await
            .unwrap()
            .proposal
            .unwrap();
    assert_eq!(
        standing().await,
        CallStanding::Listening {
            outcome: Outcome::CeremonyRequired,
            proposal: Some(proposal.id),
        }
    );
    let leave = CallCommand::Leave {
        announcement: message,
    };
    t.command(&t.b, &t.bc, leave).await;
    agree(&t, &[&c], message).await;
    assert!(!in_call(&t.a.endpoint, message, &t.b).await);
    // Joining would carry an offer to the member it has not accepted: that is refused as a message
    // of its own would be, naming the confirmation it waits for.
    let refused = t.b.endpoint.prepare_call_media(message).await;
    assert!(matches!(
        refused.err().unwrap(),
        rtk_sdk::SdkError::CeremonyRequired(id) if id == proposal.id
    ));
    t.confirm_growth().await;
    let join = t.join_command(&t.b, message).await;
    t.command(&t.b, &t.bc, join).await;
    assert_eq!(standing().await, CallStanding::Speaking);
    c.close().await;
    t.close().await;
}

/// Where a space requires that it was verified recently (§7.7), a voice waits for the comparison as a
/// message does. Leaving does not, and the voice comes back with what lifts the wait.
#[tokio::test]
async fn a_stale_verification_holds_the_voice_and_not_the_leaving() {
    let t = Team::new().await;
    let message = t.start().await;
    let join = t.join_command(&t.a, message).await;
    t.command(&t.a, &t.ac, join).await;
    let standing = || async { t.a.endpoint.call_standing(message).await.unwrap() };
    assert_eq!(standing().await, CallStanding::Speaking);
    // B hears nothing, so nobody answers what A asks.
    t.gate_b.hold();
    let require = async |within| {
        let base = t.a.endpoint.space_info(t.space).await.unwrap();
        let change = rtk_sdk::space_management::PolicyChange {
            verified_within: Some(within),
            ..Default::default()
        };
        let endpoint = &t.a.endpoint;
        let changed = endpoint.change_space_policy(t.space, base.policy_generation, change);
        t.ac.wait_accepted(changed.await.unwrap().0, WAIT)
            .await
            .unwrap();
    };
    require(rtk_sdk::VerifiedWithin::Within(DurationMs::from_mins(10))).await;
    assert_eq!(
        standing().await,
        CallStanding::Listening {
            outcome: Outcome::VerificationStale,
            proposal: None,
        }
    );
    let leave = CallCommand::Leave {
        announcement: message,
    };
    let id =
        t.a.endpoint
            .call_command(t.space, t.thread, leave)
            .await
            .unwrap();
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    assert!(!in_call(&t.a.endpoint, message, &t.a).await);
    let refused = t.a.endpoint.prepare_call_media(message).await;
    assert_eq!(refused.err().unwrap().outcome(), Outcome::VerificationStale);
    require(rtk_sdk::VerifiedWithin::Off).await;
    t.gate_b.release();
    let join = t.join_command(&t.a, message).await;
    t.command(&t.a, &t.ac, join).await;
    assert_eq!(standing().await, CallStanding::Speaking);
    t.close().await;
}

/// A contradicted space takes nothing more from this device, its voice included (§7.7).
#[tokio::test]
async fn a_contradicted_space_stops_the_voice() {
    #[derive(serde::Serialize)]
    struct Anchor {
        epoch: u64,
        digest: [u8; 32],
    }
    let t = Team::new().await;
    let message = t.start().await;
    let join = t.join_command(&t.a, message).await;
    t.command(&t.a, &t.ac, join).await;
    let epoch = t.b.endpoint.space_info(t.space).await.unwrap().epoch;
    let digest = [0; 32];
    let body = rtk_codec::to_vec(&Anchor { epoch, digest }).unwrap();
    t.send_control(&t.b, "rtk-sdk.state-anchor/1", body).await;
    eventually(&t.a.endpoint, || async { t.contradicted(&t.a).await }).await;
    assert_eq!(
        t.a.endpoint.call_standing(message).await.unwrap(),
        CallStanding::Stopped(Outcome::PolicyDenied)
    );
    t.close().await;
}

/// The recorder's clock may run ahead of the sequencer's, within what the space's other signed
/// changes allow (five minutes), and no further.
#[tokio::test]
async fn a_recorder_whose_clock_runs_ahead_records() {
    for (ahead, expected) in [
        (DurationMs::from_secs(2), Ok(())),
        (DurationMs::from_mins(4), Ok(())),
        (DurationMs::from_mins(6), Err(Outcome::PolicyDenied)),
    ] {
        let base = driven();
        let recorder = driven();
        recorder.set(base.now());
        let t = Team::with_a_on(common::Pki::new(base.clone()), recorder.clone()).await;
        let message = t.start().await;
        let join = t.join_command(&t.a, message).await;
        t.command(&t.a, &t.ac, join).await;
        recorder.advance(ahead);
        let announced = confirm_recording(&t.a, message).await;
        let result = t.ac.wait_accepted(announced, WAIT).await;
        assert_eq!(result.map(|_| ()).map_err(|e| e.outcome()), expected);
        t.settled().await;
        for endpoint in [&t.a.endpoint, &t.b.endpoint] {
            let recordings = endpoint.call_session(message).await.unwrap().recordings;
            assert_eq!(recordings.contains_key(&t.a.device), expected.is_ok());
        }
        t.close().await;
    }
}

/// A device restored from a disk snapshot older than the call has lost its record of the send
/// counters it used in it. Admitted again, it joins the running call, on counters it never used.
#[tokio::test]
async fn a_restored_device_joins_the_running_call_again() {
    let t = Team::new().await;
    let c = t.admit(15003, &[]).await;
    t.rights(c.member.principal, false, true).await;
    knows_right(&c, t.space, "call:join").await;
    let snapshot = c.member.snapshot();
    let message = t.start().await;
    let endpoint = c.member.endpoint.clone();
    eventually(&endpoint, || async {
        endpoint.call_session(message).await.is_ok()
    })
    .await;
    for _ in 0..2 {
        let join = t.join_command(&c.member, message).await;
        t.command(&c.member, &c.client, join).await;
        let leave = CallCommand::Leave {
            announcement: message,
        };
        t.command(&c.member, &c.client, leave).await;
    }
    drop(endpoint);
    let used =
        t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .generation(c.member.device);
    assert!(used >= 2);
    let c = t.restore(c, &snapshot).await;
    let CallCommand::Join { stream, .. } = t.join_command(&c.member, message).await else {
        unreachable!()
    };
    assert!(stream.generation() > used);
    let join = t.join_command(&c.member, message).await;
    let id = c
        .member
        .endpoint
        .call_command(t.space, t.thread, join)
        .await
        .unwrap();
    c.client.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.a.endpoint, || async {
        in_call(&t.a.endpoint, message, &c.member).await
    })
    .await;
    c.close().await;
    t.close().await;
}

/// A start may ring: its announcement enters every other member's inbox as the reference to join
/// by, and wakes those it names as far as their policy lets it. One that rang and ended before
/// anybody was woken wakes nobody.
#[tokio::test]
async fn a_started_call_is_announced_and_wakes_whom_it_asks_for() {
    let t = Team::new().await;
    let start = async |wake, targets: Vec<_>| {
        t.a.endpoint
            .call_start(
                t.space,
                t.thread,
                start_command(),
                wake,
                targets.into_iter().collect(),
            )
            .await
    };
    // Targets without a wake, a stranger, and somebody without `call:start` ring nobody.
    let stranger = rtk_types::PrincipalId::from_bytes([9; 16]);
    for (wake, targets, refused) in [
        (WakeLevel::None, vec![t.b.principal], Outcome::Malformed),
        (WakeLevel::Normal, vec![stranger], Outcome::NotAdmitted),
    ] {
        assert_eq!(start(wake, targets).await.unwrap_err().outcome(), refused);
    }
    let denied = t.b.endpoint.call_start(
        t.space,
        t.thread,
        start_command(),
        WakeLevel::Normal,
        Default::default(),
    );
    assert_eq!(denied.await.unwrap_err().outcome(), Outcome::PolicyDenied);

    let entry = async |message| {
        eventually(&t.b.endpoint, || async {
            t.b.endpoint.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        t.b.endpoint.inbox_entry(message).await.unwrap().unwrap()
    };
    let sequenced = async |id| {
        t.ac.wait_accepted(id, WAIT).await.unwrap();
        t.a.endpoint.sent_ref(id).await.unwrap()
    };
    let end = async |announcement| {
        t.command(&t.a, &t.ac, CallCommand::End { announcement })
            .await;
    };
    // Everyone else in the space is asked for when nobody is named.
    let id = start(WakeLevel::Normal, vec![]).await.unwrap();
    let message = sequenced(id).await;
    assert_eq!(t.a.endpoint.wake_outcome(id).await.unwrap(), None);
    assert_eq!(entry(message).await.sender, t.a.principal);
    let dispatched = t.b.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(
        (dispatched.message, dispatched.level),
        (message, WakeLevel::Normal)
    );
    let rtk_proto::DispatchPayload::Content(payload) = dispatched.message_value.payload() else {
        panic!("a call announcement");
    };
    assert_eq!(
        rtk_sdk::calls::announcement(payload),
        Some("started a call")
    );
    end(message).await;
    // Without a wake it is still in the inbox, and starts nothing.
    let message = sequenced(start(WakeLevel::None, vec![]).await.unwrap()).await;
    entry(message).await;
    assert!(t.b.endpoint.next_dispatch().await.unwrap().is_none());
    end(message).await;
    // Rang, and over before B looked.
    let message = sequenced(start(WakeLevel::Normal, vec![]).await.unwrap()).await;
    entry(message).await;
    end(message).await;
    assert_eq!(entry(message).await.state, InboxState::InboxOnly);
    assert!(t.b.endpoint.next_dispatch().await.unwrap().is_none());
    t.close().await;
}

/// Everyone in the call, and everyone else in the space, is told when a recording starts (§6.14).
#[tokio::test]
async fn a_recording_is_announced_to_every_member() {
    let t = Team::new().await;
    let message = t.start().await;
    let join = t.join_command(&t.a, message).await;
    t.command(&t.a, &t.ac, join).await;
    let announced = confirm_recording(&t.a, message).await;
    t.ac.wait_accepted(announced, WAIT).await.unwrap();
    let recording = t.a.endpoint.sent_ref(announced).await.unwrap();
    eventually(&t.b.endpoint, || async {
        t.b.endpoint.inbox_entry(recording).await.unwrap().is_some()
    })
    .await;
    let body = t.b.endpoint.body(recording).await.unwrap();
    assert_eq!(
        rtk_sdk::calls::announcement(&body.payload),
        Some("started recording the call")
    );
    t.close().await;
}
