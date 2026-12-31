//! What holds for a person in a call (PRD §6.14, §4.3, §7.7, §12.1), through the daemon API with
//! real media processes: leaving, muting and stopping take effect on their own device whatever the
//! broker, the space or a pending confirmation is doing; their voice goes no further than a
//! message of theirs would; they learn of a call without being handed a reference; and nobody is
//! left in, or told they are connected to, a call whose starter is gone.
#![cfg(feature = "calls")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/calls.rs"]
mod fixture;
#[path = "support/call_socket.rs"]
mod socket;
use fixture::{Guest, Team};
use rtk_api::{dto::*, ops as api_ops};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_types::{DurationMs, Generation, Outcome, SpaceId, Timestamp, WakeLevel};
use socket::{Socket, call_of, completed, hears, hears_within, reported, start_request, tone};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// Long enough for anything that would still be heard to arrive.
const SILENCE: Duration = Duration::from_secs(4);

/// A clock the test drives, in the past throughout: OpenMLS compares a leaf's lifetime with the
/// host's own clock too.
fn driven() -> Arc<ManualClock> {
    let now = SystemClock.now().as_millis();
    Arc::new(ManualClock::new(Timestamp::from_millis(now - 3_600_000)))
}
async fn status(socket: &Socket, request: &CallRequest) -> CallMediaView {
    completed(socket.call::<api_ops::CallMediaStatus>(request).await)
}
/// Poll `socket`'s own report of the call until it satisfies `reached`.
async fn reports(
    socket: &Socket,
    request: &CallRequest,
    what: &str,
    reached: impl Fn(&CallMediaView) -> bool,
) -> CallMediaView {
    tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let status = status(socket, request).await;
            if reached(&status) {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never reported: {what}"))
}
/// Discard what `socket` has already played back, once what was on its way has arrived.
async fn drain(socket: &Socket, request: &CallRequest) {
    tokio::time::sleep(Duration::from_millis(500)).await;
    socket.call::<api_ops::CallAudioRead>(request).await;
}
async fn list(socket: &Socket, space: SpaceId) -> Vec<CallView> {
    let page = PageRequest {
        space: Some(space),
        cursor: None,
        limit: 10,
    };
    completed(socket.call::<api_ops::CallList>(&page).await).items
}
/// A and B in a call A started, each hearing the other.
async fn talking(t: &Team, a: &Socket, b: &Socket) -> CallRequest {
    let request = call_of(a, t, true).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    completed(b.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(a, b, &request, t.a.device).await);
    assert!(hears(b, a, &request, t.b.device).await);
    request
}
fn mute(request: &CallRequest, device: rtk_types::DeviceId, muted: bool) -> CallControlRequest {
    CallControlRequest {
        announcement: request.announcement,
        device,
        muted,
    }
}
async fn may_join(t: &Team, guest: &Guest) {
    t.rights(guest.member.principal, false, true).await;
    let join = rtk_policy::Right::new("call:join").unwrap();
    common::eventually(&guest.member.endpoint, || async {
        guest
            .member
            .endpoint
            .authority_view(t.space, guest.member.principal)
            .await
            .is_ok_and(|view| view.rights.contains(&join))
    })
    .await;
}

/// PRD §4.3: B's human has not confirmed the member A admitted. B's messages wait, and so does its
/// voice, although its media follows the epoch and it hears the others. It can leave meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_hears_nobody_who_has_not_accepted_it_yet() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = talking(&t, &a, &b).await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    may_join(&t, &c).await;
    let newcomer = Socket::start(&c.member, c.client.clone(), &t.pki).await;
    completed(newcomer.call::<api_ops::CallJoin>(&request).await);
    // A admitted C, so A speaks to it. B does not, to anybody.
    assert!(hears(&a, &newcomer, &request, t.a.device).await);
    assert!(hears(&a, &b, &request, t.a.device).await);
    drain(&a, &request).await;
    assert!(!hears_within(SILENCE, &b, &newcomer, &request, t.b.device).await);
    assert!(!hears_within(SILENCE, &b, &a, &request, t.b.device).await);
    let pending = t.b.endpoint.membership_changes(t.space).await.unwrap();
    let held = CallVoice::Held {
        outcome: Outcome::CeremonyRequired,
        proposal: Some(pending.proposal.unwrap().id),
    };
    assert_eq!(status(&b, &request).await.voice, held);
    let capture = CallAudioInput {
        announcement: request.announcement,
        samples: tone(),
    };
    let queued = completed(b.call::<api_ops::CallAudioWrite>(&capture).await);
    assert_eq!(queued.voice, held);
    // Confirmed, B is heard.
    t.confirm_growth().await;
    assert!(hears(&b, &newcomer, &request, t.b.device).await);
    assert_eq!(status(&b, &request).await.voice, CallVoice::Sending);
    // Another newcomer, and this time B leaves instead of confirming: at once, and the others are
    // told although its messages would wait.
    let d = t.admit_unconfirmed(15004, &[&c]).await;
    reports(&b, &request, "the voice is held again", |status| {
        matches!(status.voice, CallVoice::Held { .. })
    })
    .await;
    let left = completed(b.call::<api_ops::CallLeave>(&request).await);
    assert_eq!(left.awaiting, None);
    assert!(!left.participants.contains(&t.b.device));
    assert_eq!(status(&b, &request).await.voice, CallVoice::Absent);
    // It comes back once its human has accepted the newcomer, and is told what it waits for.
    let pending = t.b.endpoint.membership_changes(t.space).await.unwrap();
    match b.call::<api_ops::CallJoin>(&request).await.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id,
            ..
        } => assert_eq!(proposal_id, Some(pending.proposal.unwrap().id)),
        reply => panic!("{reply:?}"),
    }
    completed(a.call::<api_ops::CallEnd>(&request).await);
    newcomer.close().await;
    a.close().await;
    b.close().await;
    d.close().await;
    c.close().await;
    t.close().await;
}

/// PRD §7.7: the endpoint stops sending in a contradicted space. Its media stops by itself, and
/// leaving works although nothing can be told to anybody there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contradicted_space_silences_its_calls_and_can_be_left() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = talking(&t, &a, &b).await;
    let epoch = t.b.endpoint.space_info(t.space).await.unwrap().epoch;
    let body = common::false_anchor(epoch);
    t.send_control(&t.b, "rtk-sdk.state-anchor/1", body).await;
    common::eventually(&t.a.endpoint, || async { t.contradicted(&t.a).await }).await;
    drain(&b, &request).await;
    assert!(!hears_within(SILENCE, &a, &b, &request, t.a.device).await);
    let shown = status(&a, &request).await;
    assert!(!shown.connected);
    assert_eq!(shown.held, Some(Outcome::PolicyDenied));
    assert_eq!(shown.voice, CallVoice::Absent);
    let asked = Instant::now();
    let left = completed(a.call::<api_ops::CallLeave>(&request).await);
    assert!(asked.elapsed() < Duration::from_secs(5));
    assert_eq!(left.awaiting, Some(Outcome::PolicyDenied));
    a.close().await;
    b.close().await;
    t.close().await;
}

/// Muting and leaving hold on this device before, and without, the sequencer's answer; the others
/// are told when they can be. Meanwhile nothing else the daemon does for the call waits either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn muting_and_leaving_do_not_wait_for_the_sequencer() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = talking(&t, &a, &b).await;
    // From here on B hears nothing from the broker.
    t.gate_b.hold();
    let asked = Instant::now();
    let muted = completed(
        b.call::<api_ops::CallMute>(&mute(&request, t.b.device, true))
            .await,
    );
    assert!(asked.elapsed() < Duration::from_secs(5));
    assert_eq!(muted.awaiting, Some(Outcome::DurablyQueued));
    let listed = completed(
        b.call::<api_ops::CallList>(&PageRequest {
            space: Some(t.space),
            ..Default::default()
        })
        .await,
    );
    assert_eq!(listed.items[0].awaiting, Some(Outcome::DurablyQueued));
    assert_eq!(status(&b, &request).await.voice, CallVoice::Muted);
    drain(&a, &request).await;
    assert!(!hears_within(SILENCE, &b, &a, &request, t.b.device).await);
    // Unmuting is not this device's word alone, so it waits; the call goes on meanwhile.
    let unmute_request = mute(&request, t.b.device, false);
    let unmute = b.call::<api_ops::CallMute>(&unmute_request);
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let asked = Instant::now();
        assert!(hears(&a, &b, &request, t.a.device).await);
        status(&b, &request).await;
        assert!(asked.elapsed() < Duration::from_secs(5), "the actor waited");
    };
    let (unmuted, ()) = tokio::join!(unmute, meanwhile);
    assert!(reported(&unmuted, Outcome::TimedOut));
    completed(
        b.call::<api_ops::CallMute>(&mute(&request, t.b.device, true))
            .await,
    );
    let asked = Instant::now();
    let left = completed(b.call::<api_ops::CallLeave>(&request).await);
    assert!(asked.elapsed() < Duration::from_secs(5));
    assert_eq!(left.awaiting, Some(Outcome::DurablyQueued));
    assert_eq!(status(&b, &request).await.voice, CallVoice::Absent);
    assert!(reported(
        &b.call::<api_ops::CallAudioRead>(&request).await,
        Outcome::TargetUnavailable
    ));
    // The others hear of it once B and the broker reach each other again.
    t.gate_b.release();
    reports(&b, &request, "the leave is told", |status| {
        status.call.awaiting.is_none() && !status.call.participants.contains(&t.b.device)
    })
    .await;
    reports(&a, &request, "B has left", |status| {
        !status.call.participants.contains(&t.b.device)
    })
    .await;
    completed(a.call::<api_ops::CallEnd>(&request).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

/// Everyone in the space finds the call by itself: in its inbox, where the announcement is the
/// reference to join by and may wake, and in the list of running calls, with who is muted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_finds_a_call_and_joins_it_without_being_handed_a_reference() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    assert!(list(&b, t.space).await.is_empty());
    let started = completed(
        a.call::<api_ops::CallStart>(&CallStartRequest {
            wake: WakeLevel::Normal,
            ..start_request(&t, true)
        })
        .await,
    );
    assert_eq!(started.wake_outcome, None);
    let inbox = InboxRequest {
        page: PageRequest {
            space: Some(t.space),
            cursor: None,
            limit: 10,
        },
        wait: DurationMs::from_secs(20),
        mentioned: false,
        replied_to: false,
    };
    // A long poll, as an agent that waits for work would do.
    let page = completed(b.call::<api_ops::Inbox>(&inbox).await);
    let [entry] = &page.messages[..] else {
        panic!("one entry: {page:?}");
    };
    assert_eq!(entry.author, t.a.principal);
    assert_eq!(entry.text.as_deref(), Some("started a call"));
    let [call] = &list(&b, t.space).await[..] else {
        panic!("one call");
    };
    assert_eq!(call.announcement, entry.message);
    assert_eq!((call.starter, call.thread), (t.a.device, t.thread));
    let request = CallRequest {
        announcement: entry.message,
    };
    completed(b.call::<api_ops::CallJoin>(&request).await);
    completed(a.call::<api_ops::CallJoin>(&request).await);
    assert!(hears(&a, &b, &request, t.a.device).await);
    completed(
        a.call::<api_ops::CallMute>(&mute(&request, t.b.device, true))
            .await,
    );
    let seen = reports(&b, &request, "B is muted", |status| {
        status.voice == CallVoice::Muted
    })
    .await;
    assert_eq!(seen.call.muted, vec![t.b.device]);
    completed(a.call::<api_ops::CallEnd>(&request).await);
    common::eventually(&t.b.endpoint, || async {
        list(&b, t.space).await.is_empty()
    })
    .await;
    a.close().await;
    b.close().await;
    t.close().await;
}

/// A daemon that stops says so: the call it serves ends, and its own participation in another's
/// call is withdrawn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopping_daemon_leaves_and_ends_its_calls() {
    let t = Team::new().await;
    t.rights(t.b.principal, true, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = talking(&t, &a, &b).await;
    b.close().await;
    reports(&a, &request, "B has left", |status| {
        status.call.participants == vec![t.a.device]
    })
    .await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    completed(b.call::<api_ops::CallJoin>(&request).await);
    a.close().await;
    reports(&b, &request, "the call is over", |status| {
        !status.call.active && !status.connected
    })
    .await;
    // The space is free for B's.
    completed(b.call::<api_ops::CallStart>(&start_request(&t, true)).await);
    b.close().await;
    t.close().await;
}

/// A starter that is gone without a word: whoever is in the call is told it has no connection, its
/// daemon asks after the starter, and the call ends when nobody answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_whose_starter_died_ends_and_can_be_replaced() {
    let clock = driven();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.rights(t.b.principal, true, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = talking(&t, &a, &b).await;
    assert!(status(&b, &request).await.connected);
    a.crash().await;
    reports(&b, &request, "no connection", |status| !status.connected).await;
    clock.advance(DurationMs::from_secs(11));
    let lost = reports(&b, &request, "the fault", |status| status.held.is_some()).await;
    assert_eq!(lost.held, Some(Outcome::TargetUnavailable));
    // The question is put to the starter once; it is not there to answer.
    common::eventually(&t.b.endpoint, || async {
        let session = t.b.endpoint.call_session(request.announcement).await;
        session.unwrap().checked.is_some()
    })
    .await;
    assert!(status(&b, &request).await.call.active);
    clock.advance(rtk_sdk::calls::SERVING_ANSWER);
    reports(&b, &request, "the call is over", |status| {
        !status.call.active
    })
    .await;
    completed(b.call::<api_ops::CallStart>(&start_request(&t, true)).await);
    b.close().await;
    t.close().await;
}

/// The same for somebody who is not in the call but wants the space for another: it is told to
/// wait, and a starter that does answer keeps its call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_asks_after_the_starter_of_the_call_in_its_way() {
    let clock = driven();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.rights(t.b.principal, true, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = call_of(&a, &t, true).await;
    let start = start_request(&t, true);
    let checked = || async {
        let session = t.b.endpoint.call_session(request.announcement).await;
        session.unwrap().checked
    };
    // Hold delivery to A so even a fast answer cannot hide the pending question from B.
    t.gate.hold();
    assert!(reported(
        &b.call::<api_ops::CallEnd>(&request).await,
        Outcome::PolicyDenied
    ));
    common::eventually(&t.b.endpoint, || async { checked().await.is_some() }).await;
    // Give A the last second to answer. Status runs B's call reconciliation while A is slow.
    let remaining = DurationMs::from_secs(1);
    clock.advance(rtk_sdk::calls::SERVING_ANSWER.saturating_sub(remaining));
    assert!(status(&b, &request).await.call.active);
    t.gate.release();
    common::eventually(&t.b.endpoint, || async { checked().await.is_none() }).await;
    clock.advance(remaining);
    assert!(status(&b, &request).await.call.active);
    a.crash().await;
    assert!(reported(
        &b.call::<api_ops::CallStart>(&start).await,
        Outcome::CasConflict
    ));
    common::eventually(&t.b.endpoint, || async { checked().await.is_some() }).await;
    clock.advance(rtk_sdk::calls::SERVING_ANSWER);
    reports(&b, &request, "the call is over", |status| {
        !status.call.active
    })
    .await;
    completed(b.call::<api_ops::CallStart>(&start).await);
    b.close().await;
    t.close().await;
}

/// PRD §12.1: B's right to be in the call was given for half a minute. When it runs out B is no
/// longer heard, by its own clock, and the call shows it gone although nobody did anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_right_that_runs_out_takes_its_holder_out_of_the_call() {
    let clock = driven();
    let t = Team::on(common::Pki::new(clock.clone())).await;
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
    let create = rtk_sdk::RoleMutation::Create;
    let id =
        t.a.endpoint
            .write_role(t.space, role, create)
            .await
            .unwrap();
    t.ac.wait_accepted(id, common::WAIT).await.unwrap();
    t.settled().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = talking(&t, &a, &b).await;
    clock.advance(DurationMs::from_secs(31));
    let capture = CallAudioInput {
        announcement: request.announcement,
        samples: tone(),
    };
    assert!(reported(
        &b.call::<api_ops::CallAudioWrite>(&capture).await,
        Outcome::PolicyDenied
    ));
    for socket in [&a, &b] {
        reports(socket, &request, "B is out", |status| {
            status.call.participants == vec![t.a.device]
        })
        .await;
    }
    completed(a.call::<api_ops::CallEnd>(&request).await);
    a.close().await;
    b.close().await;
    t.close().await;
}

/// Only the operator knows an address the other members reach. Without one there are no calls, and
/// one that cannot reach the call's forwarder is refused where it would only fail in silence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_that_cannot_carry_the_call_is_refused_with_its_reason() {
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let unset = Socket::provisioned(&t.b, t.bc.clone(), &t.pki, |components| {
        format!("[calls]\nmeasured_downlink_bps=160000\ncomponent_directory={components:?}\n")
    })
    .await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let request = call_of(&a, &t, true).await;
    let reason =
        async |socket: &Socket| match socket.call::<api_ops::CallJoin>(&request).await.reply {
            Reply::Reported {
                outcome: Outcome::TargetUnavailable,
                reason: Some(reason),
                ..
            } => reason,
            reply => panic!("{reply:?}"),
        };
    let said = reason(&unset).await;
    assert!(said.contains("configure calls.bind_ip"), "{said}");
    unset.close().await;
    let elsewhere = Socket::provisioned(&t.b, t.bc.clone(), &t.pki, |components| {
        format!(
            "[calls]\nbind_ip=\"192.0.2.7\"\nmeasured_downlink_bps=160000\ncomponent_directory={components:?}\n"
        )
    })
    .await;
    assert!(reason(&elsewhere).await.contains("cannot reach"));
    assert!(
        status(&elsewhere, &request)
            .await
            .call
            .participants
            .is_empty()
    );
    elsewhere.close().await;
    a.close().await;
    t.close().await;
}
