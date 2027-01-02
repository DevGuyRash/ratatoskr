//! A person on a telephone in a space's call (PRD §6.14, §17.6 "Phone: voice", §25 E3): the shipped
//! voice bridge between a fake of Telnyx's voice API and real media and forwarder processes. The
//! provider also forges, repeats, stalls, drops and garbles, and every way a call can end lets go
//! of the telephone.
use super::*;
use rtk_api::dto::{
    CallAudioInput, CallMediaView, CallRecordRequest, CallRequest, CallStartRequest, CallView,
    EgressPublishRequest, SpaceRequest,
};
use rtk_testkit::provider::telephone::{Telephone, loudness, opens};
use rtk_types::DeviceId;

/// Louder than anything but the tone that was sent, and quieter than that.
const LOUD: f64 = 2_500.0;
const QUIET: f64 = 250.0;
/// What each person hums, in hertz.
const PERSON: f64 = 500.0;
const ALICE: f64 = 800.0;
const BOB: f64 = 1_100.0;
const CAROL: f64 = 1_700.0;

/// The `[calls]` section of a daemon on this host, with the built media processes.
pub async fn configuration() -> String {
    let media =
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-calls-media"))
            .await
            .unwrap();
    tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-calls", "rtk-forwarder"))
        .await
        .unwrap();
    format!(
        "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=320000\ncomponent_directory={:?}\n",
        media.parent().unwrap()
    )
}

/// What a member's daemon played over a while, by who said it.
struct Played(Vec<(DeviceId, Vec<i16>)>);
impl Played {
    /// How loud `frequency` is in what `speaker` said.
    fn from(&self, speaker: DeviceId, frequency: f64) -> f64 {
        let samples: Vec<i16> = self
            .0
            .iter()
            .filter(|(sender, _)| *sender == speaker)
            .flat_map(|(_, samples)| samples.iter().copied())
            .collect();
        loudness(&samples, 48_000.0, frequency)
    }
}
/// `daemon`'s human hums at `frequency` for `time`, and hears what the call plays meanwhile.
async fn hums(daemon: &Daemon, call: &CallRequest, frequency: f64, time: Duration) -> Played {
    // A microphone does not wait for an answer: what was captured meanwhile goes with the next call,
    // as far as one call takes it.
    const MOST: u128 = 10;
    let began = tokio::time::Instant::now();
    let until = began + time;
    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sent = 0u128;
    let mut played = Vec::new();
    let mut at = 0usize;
    while tokio::time::Instant::now() < until {
        ticker.tick().await;
        let captured = began.elapsed().as_millis() / 20 + 1;
        let frames = (captured - sent).clamp(1, MOST) as usize;
        sent = captured;
        let samples = (at..at + 960 * frames)
            .map(|index| {
                let turn = std::f64::consts::TAU * frequency * index as f64 / 48_000.0;
                (9_000.0 * turn.sin()) as i16
            })
            .collect();
        at += 960 * frames;
        daemon
            .call::<ops::CallAudioWrite>(&CallAudioInput {
                announcement: call.announcement,
                samples,
            })
            .await;
        if let Reply::Completed { result } = daemon.call::<ops::CallAudioRead>(call).await.reply {
            played.extend(
                result
                    .frames
                    .into_iter()
                    .map(|frame| (frame.sender, frame.samples)),
            );
        }
    }
    Played(played)
}

/// A bridge with its telephone's number, and Alice and Bob talking in their space's call.
struct Line {
    r: Running,
    call: CallRequest,
}
impl Line {
    async fn start() -> Self {
        let r = Running::start(&VOICE).await;
        for (member, rights) in [
            (
                &r.base.alice,
                &["call:start", "call:join", "space:admin"][..],
            ),
            (&r.base.bob, &["call:join"]),
            (&r.base.carol, &["call:join"]),
            (&r.base.member, &["call:join"]),
        ] {
            r.base
                .grant(member, |held| {
                    held.extend(
                        rights
                            .iter()
                            .map(|right| rtk_policy::Right::new(*right).unwrap()),
                    );
                })
                .await;
        }
        let call = Self::call(&r).await;
        let line = Self { r, call };
        line.settled().await;
        line
    }
    /// Alice starts a call, and she and Bob join it.
    async fn call(r: &Running) -> CallRequest {
        let space = r.base.space;
        let thread = r
            .base
            .alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread;
        let started = completed(
            r.alice
                .call::<ops::CallStart>(&CallStartRequest {
                    space,
                    thread,
                    hidden_speaking: Some(true),
                    wake: Default::default(),
                    wake_targets: vec![],
                })
                .await
                .reply,
        );
        let call = CallRequest {
            announcement: started.call.announcement,
        };
        completed(r.alice.call::<ops::CallJoin>(&call).await.reply);
        world::until(&r.base.bob.endpoint, || async {
            r.base
                .bob
                .endpoint
                .call_session(call.announcement)
                .await
                .ok()
        })
        .await;
        completed(r.bob.call::<ops::CallJoin>(&call).await.reply);
        call
    }
    /// The bridge holds the call and may join it.
    async fn settled(&self) {
        let bridge = &self.r.base.member;
        let join = rtk_policy::Right::new("call:join").unwrap();
        awaited("the bridge to know the call and its right", || async {
            bridge
                .endpoint
                .call_session(self.call.announcement)
                .await
                .is_ok()
                && bridge
                    .endpoint
                    .authority_view(self.r.base.space, bridge.principal)
                    .await
                    .is_ok_and(|view| view.rights.contains(&join))
        })
        .await;
    }
    fn bridge(&self) -> DeviceId {
        self.r.base.member.device
    }
    async fn seen_by(&self, daemon: &Daemon) -> CallView {
        let status: CallMediaView =
            completed(daemon.call::<ops::CallMediaStatus>(&self.call).await.reply);
        status.call
    }
    /// The legs the bridge placed, oldest first.
    fn placed(&self) -> Vec<rtk_testkit::provider::telephone::Leg> {
        self.r
            .fake
            .legs()
            .into_iter()
            .filter(|leg| leg.stream_url.is_some())
            .collect()
    }
    /// The person dials the bridge's number, is turned away and is called back.
    async fn calls_back(&self, event: &str) -> String {
        let before = self.placed().len();
        // Whoever dials while the bridge still ends the call before is only turned away, and dials
        // again.
        let deadline = tokio::time::Instant::now() + PATIENCE;
        let mut dials = 0;
        while self.placed().len() == before {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the telephone never rang, and its number was dialed {dials} times"
            );
            dials += 1;
            let dial = match dials {
                1 => event.to_owned(),
                more => format!("{event}-{more}"),
            };
            let dialed = self.r.fake.dials(&dial, PHONE, seconds());
            assert_eq!(self.r.delivers(&dialed).await, 200);
            let again = tokio::time::Instant::now() + Duration::from_secs(5);
            while self.placed().len() == before && tokio::time::Instant::now() < again {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        assert_eq!(
            self.r.fake.leg(&format!("v3:{event}")).ended.as_deref(),
            Some("reject"),
            "whoever called is turned away: a number is no proof"
        );
        let leg = self.placed().pop().unwrap();
        assert_eq!(leg.number, PHONE);
        leg.id
    }
    /// The person picks up, and the provider reports it.
    async fn picks_up(&self, leg: &str) -> Telephone {
        let telephone = self.r.fake.picks_up(&self.r.ca, leg, seconds()).await;
        let event = format!("answered-{leg}");
        let answered = self
            .r
            .fake
            .reports_leg(&event, "call.answered", leg, seconds());
        assert_eq!(self.r.delivers(&answered).await, 200);
        telephone
    }
    /// The person picks up, hears who listens, and presses the key.
    async fn joins(&self, event: &str) -> Telephone {
        let leg = self.calls_back(event).await;
        let telephone = self.picks_up(&leg).await;
        telephone.hums(Some(PERSON));
        self.told(&leg, "press 1").await;
        telephone.presses('1');
        self.carried(true).await;
        telephone
    }
    /// Bob records the call. A device that records says first what leaves it: a recording is one more
    /// destination in a declaration the space already holds (PRD §7.5, §6.14).
    async fn records(&self) {
        let r = &self.r;
        let bob = &r.base.bob;
        let info = bob.endpoint.space_info(r.base.space).await.unwrap();
        let declaration = rtk_labels::inventory::EgressDeclaration {
            space: r.base.space,
            member: bob.principal,
            device: bob.device,
            policy_generation: info.policy_generation,
            issued_at: bob.endpoint.now(),
            refresh_interval: rtk_types::DurationMs::from_days(1),
            destinations: vec![],
            persists_plaintext_to_disk: false,
            user_backup: false,
            backup_includes_custodian_keys: false,
            unmediated_paths: vec![],
            unknown_paths: vec![],
        };
        completed(
            r.bob
                .call::<ops::EgressPublish>(&EgressPublishRequest {
                    space: r.base.space,
                    declaration: Rce::new(&declaration).unwrap(),
                    org_attestation: None,
                })
                .await
                .reply,
        );
        let proposal = completed(
            r.bob
                .call::<ops::CallRecord>(&CallRecordRequest {
                    announcement: self.call.announcement,
                    recorder: bob.principal,
                    transcribe: false,
                    approval: None,
                })
                .await
                .reply,
        )
        .proposal
        .decode()
        .unwrap();
        confirm(&r.bob, bob, proposal.id).await;
        awaited("the call to show that Bob records", || async {
            self.seen_by(&r.bob).await.recorders.contains(&bob.device)
        })
        .await;
    }
    /// Whatever rings goes on ringing until the provider gives up.
    async fn nobody_answers(&self) {
        for leg in self.placed() {
            if leg.ended.is_none() {
                self.r.fake.hangs_up(&leg.id);
                let event = format!("hangup-{}", leg.id);
                let over = self
                    .r
                    .fake
                    .reports_leg(&event, "call.hangup", &leg.id, seconds());
                assert_eq!(self.r.delivers(&over).await, 200);
            }
        }
    }
    /// The telephone was told `words`, and the provider reports that they were spoken to the end.
    async fn told(&self, leg: &str, words: &str) {
        self.said(leg, words).await;
        self.spoken(leg).await;
    }
    /// The provider reports that everything it was given to say on `leg` was spoken. It repeats what
    /// it reported before, which changes nothing.
    async fn spoken(&self, leg: &str) {
        for index in 0..self.r.fake.leg(leg).said.len() {
            let event = format!("spoken-{leg}-{index}");
            let spoken = self
                .r
                .fake
                .reports_leg(&event, "call.speak.ended", leg, seconds());
            assert_eq!(self.r.delivers(&spoken).await, 200);
        }
    }
    async fn said(&self, leg: &str, words: &str) {
        awaited(&format!("the telephone to be told {words:?}"), || async {
            self.r
                .fake
                .leg(leg)
                .said
                .iter()
                .any(|said| said.contains(words))
        })
        .await;
    }
    /// Alice and Bob both see whether a telephone is in the call.
    async fn carried(&self, expected: bool) {
        for daemon in [&self.r.alice, &self.r.bob] {
            awaited("the call to show the telephone", || async {
                let view = self.seen_by(daemon).await;
                view.participants.contains(&self.bridge()) == expected
                    && view.phones.len() == usize::from(expected)
            })
            .await;
        }
    }
    /// The telephone and the members hear each other. Bob's daemon hums too.
    async fn talks(&self, telephone: &Telephone) {
        awaited("everyone to hear everyone", || async {
            let time = Duration::from_secs(2);
            let (alice, bob, [heard]) = tokio::join!(
                hums(&self.r.alice, &self.call, ALICE, time),
                hums(&self.r.bob, &self.call, BOB, time),
                telephone.hears([ALICE], time),
            );
            let (alice, bob) = (
                alice.from(self.bridge(), PERSON),
                bob.from(self.bridge(), PERSON),
            );
            let everyone = alice > LOUD && bob > LOUD && heard > LOUD;
            if !everyone {
                for (who, daemon) in [
                    ("alice", &self.r.alice),
                    ("bob", &self.r.bob),
                    ("bridge", &self.r.bridge_daemon),
                ] {
                    let status = daemon.call::<ops::CallMediaStatus>(&self.call).await.reply;
                    if let Reply::Completed { result } = status {
                        eprintln!(
                            "{who}: connected {} held {:?} voice {:?}",
                            result.connected, result.held, result.voice
                        );
                    } else {
                        eprintln!("{who}: {status:?}");
                    }
                }
                eprintln!(
                    "telephone heard by Alice at {alice:.0} and by Bob at {bob:.0}, Alice heard on it at \
                     {heard:.0}, line open: {}",
                    telephone.connected()
                );
            }
            everyone
        })
        .await;
    }
    /// The telephone is let go: its stream is closed, its leg is ended and the call shows it no more.
    async fn let_go(&self, telephone: &Telephone, by: &str) {
        awaited("the leg to be ended", || async {
            self.r.fake.leg(&telephone.leg).ended.as_deref() == Some(by)
        })
        .await;
        assert!(!telephone.connected(), "no audio crosses any more");
    }
    async fn close(self) {
        self.r.close().await;
    }
}

#[test]
fn a_person_on_a_telephone_takes_part_in_a_call() {
    world::on_large_stack(person);
}
async fn person() {
    let _serial = SERIAL.lock().await;
    let line = Line::start().await;
    let r = &line.r;

    // Nobody but the provider can make the bridge ring anyone.
    let dialed = r.fake.dials("forged", PHONE, seconds());
    let mut forged = dialed.clone();
    forged.body.push(b' ');
    assert_eq!(r.delivers(&forged).await, 401);
    let mut unsigned = dialed.clone();
    unsigned.headers.remove("telnyx-signature-ed25519");
    assert!(matches!(r.delivers(&unsigned).await, 400 | 401));
    let kept = r.fake.dials("kept", PHONE, seconds() - 301);
    assert_eq!(r.delivers(&kept).await, 401);
    // Another number is turned away, and nobody is called.
    let stranger = r.fake.dials("stranger", "+15550100042", seconds());
    assert_eq!(r.delivers(&stranger).await, 200);
    awaited("the stranger to be turned away", || async {
        r.fake.leg("v3:stranger").ended.is_some()
    })
    .await;

    // The person is called back once, however often the provider reports the call.
    let leg = line.calls_back("ring").await;
    let again = r
        .fake
        .reports_leg("ring", "call.initiated", "v3:ring", seconds());
    assert_eq!(r.delivers(&again).await, 200);
    assert_eq!(line.placed().len(), 1);

    // The stream is the provider's alone, at the address it was given.
    let url = r.fake.leg(&leg).stream_url.unwrap();
    let elsewhere = format!("{}{}", &url[..url.len() - 64], "0".repeat(64));
    let headers = |url: &str, at| r.fake.stream_headers(url, at).to_vec();
    for (url, headers, status) in [
        (&url, vec![], 401),
        (&url, headers(&elsewhere, seconds()), 401),
        (&url, headers(&url, seconds() - 301), 401),
        (&elsewhere, headers(&elsewhere, seconds()), 404),
    ] {
        assert_eq!(opens(&r.ca, url, &headers).await, status);
    }

    // They pick up and are told who listens. Until they agree nothing crosses either way.
    let telephone = line.picks_up(&leg).await;
    telephone.hums(Some(PERSON));
    line.told(&leg, "Telnyx and the telephone carriers hear everything")
        .await;
    telephone.presses('5');
    let time = Duration::from_secs(3);
    let (alice, _, [heard]) = tokio::join!(
        hums(&r.alice, &line.call, ALICE, time),
        hums(&r.bob, &line.call, BOB, time),
        telephone.hears([ALICE], time),
    );
    assert!(alice.from(line.bridge(), PERSON) < QUIET && heard < QUIET);
    line.carried(false).await;

    telephone.presses('1');
    line.carried(true).await;
    let view = line.seen_by(&r.alice).await;
    let phone = &view.phones[0];
    assert_eq!(phone.device, line.bridge());
    assert_eq!(
        phone.caller,
        format!("voice:{}/{PHONE}", known::APPLICATION)
    );
    for party in ["Telnyx", "carriers"] {
        assert!(phone.heard_by.contains(party), "{}", phone.heard_by);
    }
    let inventory = completed(
        r.alice
            .call::<ops::SpaceInventory>(&SpaceRequest {
                space: r.base.space,
            })
            .await
            .reply,
    );
    assert!(
        inventory
            .declared_destinations
            .contains("Phone calls through Telnyx and the telephone carriers"),
        "{}",
        inventory.declared_destinations
    );
    line.talks(&telephone).await;

    // Carol never let her words onto a telephone: the others hear her, it does not, and the person
    // is told that somebody is missing.
    let calls = configuration().await;
    let carol = Daemon::configured(&r.base, &r.base.carol, r.base.c.clone(), &calls).await;
    completed(carol.call::<ops::CallJoin>(&line.call).await.reply);
    line.told(&leg, "One person here").await;
    assert!(
        line.seen_by(&carol).await.phones[0]
            .heard_by
            .contains("cannot hear you")
    );
    let mute = |muted| rtk_api::dto::CallControlRequest {
        announcement: line.call.announcement,
        device: line.bridge(),
        muted,
    };
    completed(r.alice.call::<ops::CallMute>(&mute(true)).await.reply);
    line.told(&leg, "You are muted").await;
    completed(r.alice.call::<ops::CallMute>(&mute(false)).await.reply);
    awaited("Carol to be heard by Alice", || async {
        let time = Duration::from_secs(2);
        let (alice, _) = tokio::join!(
            hums(&r.alice, &line.call, ALICE, time),
            hums(&carol, &line.call, CAROL, time),
        );
        alice.from(r.base.carol.device, CAROL) > LOUD
    })
    .await;
    // Both talk at once: the telephone plays Alice and never Carol.
    awaited("Alice on the telephone while Carol talks", || async {
        let time = Duration::from_secs(3);
        let (_, _, [agreed, withheld]) = tokio::join!(
            hums(&r.alice, &line.call, ALICE, time),
            hums(&carol, &line.call, CAROL, time),
            telephone.hears([ALICE, CAROL], time),
        );
        assert!(withheld < QUIET, "{withheld}");
        agreed > LOUD
    })
    .await;
    completed(carol.call::<ops::CallLeave>(&line.call).await.reply);

    // Bob records. The person is told, as everyone in the space is.
    line.records().await;
    // Their voice stays out until they have heard that to its end: what the call still plays of it
    // was on its way.
    line.said(&leg, "being recorded").await;
    let time = Duration::from_secs(3);
    hums(&r.alice, &line.call, ALICE, time).await;
    let alice = hums(&r.alice, &line.call, ALICE, time).await;
    assert!(alice.from(line.bridge(), PERSON) < QUIET);
    let status = completed(r.bob.call::<ops::CallMediaStatus>(&line.call).await.reply);
    let recorded = std::path::Path::new(&status.recording_directory.unwrap())
        .join(format!("{}.pcm", line.bridge()).replace(':', "-"));
    let voiced = std::fs::read(recorded)
        .unwrap()
        .as_chunks::<{ 8 + 2 * 960 }>()
        .0
        .iter()
        .filter(|frame| {
            let samples = frame[8..].as_chunks::<2>().0;
            samples
                .iter()
                .any(|sample| i16::from_le_bytes(*sample).unsigned_abs() > 2_000)
        })
        .count();
    assert!(voiced < 50, "{voiced} frames of a voice that did not know");
    line.spoken(&leg).await;
    line.talks(&telephone).await;

    // The group's keys change under the call when somebody else is admitted to the space.
    let epoch = |endpoint: rtk_sdk::Endpoint| async move {
        endpoint.space_info(r.base.space).await.unwrap().epoch
    };
    let before = epoch(r.base.member.endpoint.clone()).await;
    let (_dave, dave_client) = r.base.admits_another().await;
    awaited("the new epoch at the bridge", || async {
        epoch(r.base.member.endpoint.clone()).await > before
    })
    .await;
    line.talks(&telephone).await;

    // They hang up.
    r.fake.hangs_up(&leg);
    telephone.sends(r#"{"event":"stop","stop":{"user_id":"user"}}"#);
    line.carried(false).await;
    line.let_go(&telephone, "gone").await;
    assert_eq!(line.placed().len(), 1, "nobody is called again");

    // Somebody else claims the number, and nobody ever presses the key: the telephone rings three
    // times, and then no more, although the call goes on.
    let mut dials = 0;
    while line.placed().len() < 4 {
        dials += 1;
        assert!(
            dials < 100,
            "the telephone rang {} times",
            line.placed().len()
        );
        let dialed = r.fake.dials(&format!("vain-{dials}"), PHONE, seconds());
        assert_eq!(r.delivers(&dialed).await, 200);
        tokio::time::sleep(Duration::from_secs(4)).await;
        line.nobody_answers().await;
    }
    line.nobody_answers().await;
    for again in ["again-1", "again-2"] {
        tokio::time::sleep(ROUND).await;
        let dialed = r.fake.dials(again, PHONE, seconds());
        assert_eq!(r.delivers(&dialed).await, 200);
        awaited("the caller to be turned away", || async {
            r.fake.leg(&format!("v3:{again}")).ended.is_some()
        })
        .await;
    }
    tokio::time::sleep(ROUND).await;
    assert_eq!(line.placed().len(), 4, "the telephone is left alone");
    carol.close().await;
    drop(dave_client);
    line.close().await;
}

#[test]
fn a_telephone_line_that_misbehaves_costs_no_more_than_itself() {
    world::on_large_stack(faults);
}
async fn faults() {
    let _serial = SERIAL.lock().await;
    let line = Line::start().await;
    let r = &line.r;
    // The answer to the ringing is lost: it may be ringing, so it is not rung again, and whoever
    // picks up is served.
    let dialed = r.fake.dials("lost", PHONE, seconds());
    r.fake.fail_after(1, Fault::LostAnswer);
    assert_eq!(r.delivers(&dialed).await, 200);
    awaited("the telephone to ring", || async {
        line.placed().len() == 1
    })
    .await;
    let leg = line.placed()[0].id.clone();
    let mut telephone = line.picks_up(&leg).await;
    telephone.hums(Some(PERSON));
    line.told(&leg, "press 1").await;
    telephone.presses('1');
    line.carried(true).await;
    line.talks(&telephone).await;
    // What cannot be read is dropped, and the call goes on.
    for garbage in [
        "not json",
        "{}",
        r#"{"event":"media"}"#,
        r#"{"event":"media","media":{"track":"inbound","chunk":"x","payload":"////"}}"#,
        r#"{"event":"media","media":{"track":"inbound","chunk":"999999","payload":"***"}}"#,
        r#"{"event":"dtmf","dtmf":{"digit":"12"}}"#,
    ] {
        telephone.sends(garbage);
    }
    line.talks(&telephone).await;
    // The provider loses the connection and opens it again.
    telephone.lose_line();
    tokio::time::sleep(Duration::from_secs(2)).await;
    telephone.reconnects(&r.ca, &r.fake, seconds()).await;
    line.talks(&telephone).await;
    assert_eq!(line.placed().len(), 1);
    // A stream that carries nothing is a lost one: the telephone is let go.
    telephone.stalls();
    line.carried(false).await;
    line.let_go(&telephone, "hangup").await;

    // Callers who give up at once are no fault of the provider's: it is still trusted with the
    // person's call. The bridge turns away few at once and lets the others ring, so on a slow
    // machine more than three have to call before three were turned away too late.
    let mut callers: Vec<String> = Vec::new();
    while callers
        .iter()
        .filter(|leg| r.fake.leg(leg).late > 0)
        .count()
        < 3
    {
        assert!(
            callers.len() < 12,
            "three hasty callers to be turned away too late"
        );
        let stranger = format!("hasty-{}", callers.len());
        let dialed = r.fake.dials(&stranger, "+15550100042", seconds());
        let leg = format!("v3:{stranger}");
        r.fake.hangs_up(&leg);
        assert_eq!(r.delivers(&dialed).await, 200);
        let _ = tokio::time::timeout(ROUND, async {
            while r.fake.leg(&leg).late == 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await;
        callers.push(leg);
    }

    // A provider that only talks nonsense is not listened to for long.
    let telephone = line.joins("nonsense").await;
    for _ in 0..60 {
        telephone.sends("nonsense");
    }
    line.carried(false).await;
    line.let_go(&telephone, "hangup").await;

    // The bridge's media never gets a connection. The person is not left in silence.
    for daemon in [&r.alice, &r.bob] {
        awaited("the members' own media", || async {
            let status = daemon.call::<ops::CallMediaStatus>(&line.call).await.reply;
            matches!(status, Reply::Completed { result } if result.connected)
        })
        .await;
    }
    rtk_env::failpoints::set("calls.answer", rtk_env::failpoints::Action::Error);
    let telephone = line.joins("unconnected").await;
    line.carried(false).await;
    line.let_go(&telephone, "hangup").await;
    rtk_env::failpoints::remove("calls.answer");

    // The call is recorded, and nothing can be said on the telephone: nobody stays who may not know.
    let telephone = line.joins("unwarned").await;
    rtk_env::failpoints::set("phone.say", rtk_env::failpoints::Action::Error);
    line.records().await;
    line.carried(false).await;
    line.let_go(&telephone, "hangup").await;
    rtk_env::failpoints::remove("phone.say");
    let said = r.fake.leg(&telephone.leg).said;
    assert!(!said.iter().any(|said| said.contains("recorded")));

    // The call ends for everyone. The first hangup's answer is lost, and it is told again.
    let telephone = line.joins("ended").await;
    line.told(&telephone.leg, "being recorded").await;
    r.fake.fail_next(Fault::RateLimited);
    completed(r.alice.call::<ops::CallEnd>(&line.call).await.reply);
    line.let_go(&telephone, "hangup").await;
    // Without a call there is nothing to join, and nobody is called back.
    let placed = line.placed().len();
    let dialed = r.fake.dials("no-call", PHONE, seconds());
    assert_eq!(r.delivers(&dialed).await, 200);
    awaited("the caller to be turned away", || async {
        r.fake.leg("v3:no-call").ended.is_some()
    })
    .await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(line.placed().len(), placed);
    line.close().await;
}

#[test]
fn a_running_telephone_stops_hearing_members_after_manifest_withdrawal() {
    world::on_large_stack(withdraw_voice_consent);
}

async fn withdraw_voice_consent() {
    let _serial = SERIAL.lock().await;
    let line = Line::start().await;
    let telephone = line.joins("voice-consent").await;
    line.talks(&telephone).await;
    let r = &line.r;
    r.base.member.withdraw_manifest(&r.base.world.pki).await;

    // Bob must still hear Alice, so silence on the telephone cannot be
    // explained by an idle sender or a stopped space call.
    awaited("Alice audible only inside the space", || async {
        let time = Duration::from_secs(3);
        let (_, bob, [alice_on_phone]) = tokio::join!(
            hums(&r.alice, &line.call, ALICE, time),
            hums(&r.bob, &line.call, BOB, time),
            telephone.hears([ALICE], time),
        );
        bob.from(r.base.alice.device, ALICE) > LOUD && alice_on_phone < QUIET
    })
    .await;
    line.close().await;
}

#[test]
fn a_detached_bridge_and_a_space_that_no_longer_holds_let_the_telephone_go() {
    world::on_large_stack(withdrawn);
}
async fn withdrawn() {
    let _serial = SERIAL.lock().await;
    let line = Line::start().await;
    let telephone = line.joins("detached").await;
    line.talks(&telephone).await;
    // On a busy machine the bridge's exchange with its media takes far longer than the 20 ms of a
    // frame. Everyone still hears everyone.
    let slow = rtk_env::failpoints::Action::Sleep(200);
    rtk_env::failpoints::set("calls.voice", slow);
    line.talks(&telephone).await;
    rtk_env::failpoints::remove("calls.voice");
    let _: BridgeDetached = completed(
        line.r
            .alice
            .call::<ops::BridgeDetach>(&RegistrationRequest {
                registration: line.r.view.registration,
            })
            .await
            .reply,
    );
    line.carried(false).await;
    line.let_go(&telephone, "hangup").await;
    let placed = line.placed().len();
    let dialed = line.r.fake.dials("after", PHONE, seconds());
    assert_eq!(line.r.delivers(&dialed).await, 200);
    tokio::time::sleep(ROUND).await;
    assert_eq!(
        line.placed().len(),
        placed,
        "a detached bridge calls nobody"
    );
    line.close().await;
}

#[test]
fn a_contradicted_space_and_a_stopping_daemon_let_the_telephone_go() {
    world::on_large_stack(stopped);
}
async fn stopped() {
    let _serial = SERIAL.lock().await;
    let line = Line::start().await;
    let telephone = line.joins("contradicted").await;
    line.talks(&telephone).await;
    // The bridge learns that somebody holds another history of the space (PRD §7.7).
    line.r.base.contradicts().await;
    line.let_go(&telephone, "hangup").await;
    line.close().await;

    // The answer to the ringing is lost, somebody picks up, and the bridge dies before their audio
    // arrives. It took the report of the answer, so it knows which leg to end when it comes back.
    let mut line = Line::start().await;
    let dialed = line.r.fake.dials("crashed", PHONE, seconds());
    line.r.fake.fail_after(1, Fault::LostAnswer);
    assert_eq!(line.r.delivers(&dialed).await, 200);
    awaited("the telephone to ring", || async {
        line.placed().len() == 1
    })
    .await;
    let leg = line.placed()[0].id.clone();
    let answered = line
        .r
        .fake
        .reports_leg("crashed-answer", "call.answered", &leg, seconds());
    assert_eq!(line.r.delivers(&answered).await, 200);
    rtk_env::failpoints::set("phone.farewell", rtk_env::failpoints::Action::Error);
    line.r.service.shutdown().await;
    rtk_env::failpoints::remove("phone.farewell");
    assert_eq!(line.r.fake.leg(&leg).ended, None);
    line.r.service = BridgeServiceWorker::start(
        line.r.bridge_daemon.context.clone(),
        line.r.custody.gate(),
        line.r.role.clone(),
    )
    .unwrap();
    awaited("the leg to be ended after the restart", || async {
        line.r.fake.leg(&leg).ended.as_deref() == Some("hangup")
    })
    .await;

    // The daemon stops in the middle of a call: the person is not left on a silent line.
    let telephone = line.joins("stopping").await;
    line.talks(&telephone).await;
    let fake = &line.r.fake;
    assert!(fake.leg(&telephone.leg).ended.is_none());
    let leg = telephone.leg.clone();
    let Line { r, .. } = line;
    let Running {
        service,
        fake,
        bridge_daemon,
        alice,
        alice_worker,
        bob,
        bob_worker,
        custody,
        base,
        ..
    } = r;
    service.shutdown().await;
    assert_eq!(fake.leg(&leg).ended.as_deref(), Some("hangup"));
    assert!(!telephone.connected());
    alice_worker.shutdown().await;
    bob_worker.shutdown().await;
    bridge_daemon.close().await;
    alice.close().await;
    bob.close().await;
    custody.close().await;
    drop(base);
}
