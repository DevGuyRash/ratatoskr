#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! A platform user starts talking by messaging the bridge's own account (PRD §17.6 "Start talking",
//! §6.11): the running bridge service takes the authenticated command, says what it would create
//! before it creates anything, and asks the counterpart through the space; the counterpart's own
//! consent decides, and its endpoint answers, joins and is joined, all through the processes'
//! rounds and not through the helpers they call.
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/shown.rs"]
mod shown;
#[path = "support/world.rs"]
mod world;
use rtk_bridges::{
    Platform,
    dialogue::{Dialogue, NATIVE_OFFER},
    inbound::{Inbound, InboundSource},
    outbound::operation_descriptors,
    principal,
    registration::Registration,
    service::{Round, Service},
    start::{
        ASKED_TOO_OFTEN, HAS_JOINED, NOT_IN_YET, NOT_KNOWN_YET, PAIRING_UNAVAILABLE, UNREACHABLE,
    },
    store::BridgeStore,
};
use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
use rtk_types::{ConfidentialityLabel, DurationMs, Outcome, SpaceId};
use std::sync::{Arc, Mutex};
use world::{BOB_HANDLE, CAROL_HANDLE, NoFiles, OffsetClock, SERIAL, Scenario, Terms, until};

/// Hands over the events it is given, once.
#[derive(Default)]
struct Events(Mutex<Vec<rtk_bridges::ingest::VerifiedEvent>>);
struct Connection(Arc<Events>);
impl InboundSource for Connection {
    type Ack = ();
    async fn next(
        &self,
        _: &Registration,
    ) -> rtk_bridges::Result<Vec<(rtk_bridges::Result<Inbound>, ())>> {
        Ok(std::mem::take(&mut *self.0.0.lock().unwrap())
            .into_iter()
            .map(|event| (Ok(Inbound::Event(event)), ()))
            .collect())
    }
    async fn commit(&self, _: &Registration, _: Vec<()>) -> rtk_bridges::Result<()> {
        Ok(())
    }
}

/// The bridge process as it runs, over an attached bridge, with a counterpart's daemon store.
struct Journey {
    s: Box<Scenario>,
    service: Service<platform::FakeTransport, Connection, NoFiles>,
    events: Arc<Events>,
    store: BridgeStore,
    _dir: tempfile::TempDir,
}
impl Journey {
    async fn new() -> Self {
        Self::on(Scenario::new().await).await
    }
    async fn on(s: Box<Scenario>) -> Self {
        s.adopted().await;
        s.bridge_reads_the_log().await;
        let events = Arc::new(Events::default());
        let service = Self::service(&s, &events);
        let dir = tempfile::tempdir().unwrap();
        let store = BridgeStore::new(
            rtk_store::EndpointStore::open(dir.path().join("member.db")).unwrap(),
            s.world.pki.pool.clone(),
        );
        Self {
            s,
            service,
            events,
            store,
            _dir: dir,
        }
    }

    fn service(
        s: &Scenario,
        events: &Arc<Events>,
    ) -> Service<platform::FakeTransport, Connection, NoFiles> {
        Service {
            bridge: s.bridge.clone(),
            source: Connection(events.clone()),
            files: NoFiles,
            spaces: vec![s.served()],
            pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
        }
    }
    fn restart(mut self) -> Self {
        self.s.base.restart_bridge();
        self.service = Self::service(&self.s, &self.events);
        self
    }

    /// The platform user `user` sends the bridge's account `talk <text>`; one round of the
    /// bridge process follows.
    async fn talks(&self, user: &str, text: &str) -> Round {
        let event = self.s.slack_command(user, "/talk", text).await;
        self.events.0.lock().unwrap().push(event);
        self.service.round().await
    }
    /// What the bridge has told `user`, in order.
    fn told(&self, user: &str) -> Vec<String> {
        self.s
            .fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path == "/api/chat.postMessage")
            .filter_map(|seen| serde_json::from_slice::<serde_json::Value>(&seen.body).ok())
            .filter(|body| body["channel"] == user)
            .map(|body| body["text"].as_str().unwrap().to_owned())
            .collect()
    }
    /// A round of the counterpart's daemon: the invitations it holds, its consent's answers and
    /// the Welcomes it was left.
    async fn counterpart(&self, who: &sdk::Member) -> principal::PairReport {
        let client = if who.principal == self.s.bob.principal {
            &self.s.b
        } else {
            &self.s.c
        };
        principal::serve_pairs(
            &who.endpoint,
            client,
            &self.store,
            self.s.space,
            self.s.member.principal,
        )
        .await
        .unwrap()
    }
    /// The bridge and the members hear nothing new of the space they share, or everything again.
    fn cut_off(&self, cut_off: bool) {
        let spaces = if cut_off { vec![self.s.space] } else { vec![] };
        self.s.world.held.send_replace(deployment::Held {
            spaces,
            ..Default::default()
        });
    }
    /// What the bridge reads of the dialogue in the shared space, once it holds all that Bob sent.
    async fn read_by_the_bridge(&self) -> Vec<Dialogue> {
        let (member, bob) = (&self.s.member.endpoint, &self.s.bob.endpoint);
        let sent = bob.space_info(self.s.space).await.unwrap().cursor;
        sdk::eventually(member, || async {
            member.space_info(self.s.space).await.unwrap().cursor >= sent
        })
        .await;
        let read = rtk_bridges::dialogue::read_all(member, self.s.space, rtk_types::Seq(0));
        let read = read.await.unwrap().into_iter();
        read.filter_map(|(_, said)| said).collect()
    }
    /// The bridged pairs the bridge has invited anybody into.
    async fn invited_pairs(
        &self,
    ) -> std::collections::BTreeMap<rtk_types::RegistrationId, SpaceId> {
        let read = self.read_by_the_bridge().await.into_iter();
        read.filter_map(|said| match said {
            Dialogue::PairInvitation {
                registration,
                space,
                ..
            } => Some((registration, space)),
            _ => None,
        })
        .collect()
    }
    /// Rounds of the bridge until `user` was told `count` things. What they were told then.
    async fn told_in_all(&self, user: &str, count: usize) -> Vec<String> {
        until(&self.s.member.endpoint, || async {
            self.service.round().await;
            let told = self.told(user);
            (told.len() >= count).then_some(told)
        })
        .await
    }
    /// Rounds of the bridge and the counterpart until the counterpart has joined a pair.
    async fn joined(&self, who: &sdk::Member) -> SpaceId {
        until(&who.endpoint, || async {
            self.service.round().await;
            self.counterpart(who).await.joined.pop()
        })
        .await
    }
}

/// `member` narrows the manifest it holds by one more rule.
async fn also(member: &sdk::Member, rule: ConsentRule) {
    let held = member
        .endpoint
        .consent_manifest(member.principal)
        .await
        .unwrap()
        .unwrap()
        .statement;
    let mut rules = held.rules.clone();
    rules.push(rule);
    let narrowed = rtk_proto::ConsentManifest {
        version: held.version + 1,
        base_version: Some(held.version),
        rules,
        ..held
    };
    member.endpoint.narrow_consent(narrowed).await.unwrap();
}

/// Nobody makes contact by an invitation into `space`.
fn no_contact_in(space: SpaceId) -> ConsentRule {
    ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Contact,
        ConsentDecision::Deny,
        None,
        ConsentScope::Space(space),
        None,
        false,
        None,
        None,
    )
    .unwrap()
}
fn contact(subject: ConsentSubject, decision: ConsentDecision, pki: &sdk::Pki) -> ConsentRule {
    ConsentRule::new(
        subject,
        ConsentAction::Contact,
        decision,
        None,
        ConsentScope::Global,
        Some(pki.now().saturating_add(DurationMs::from_days(29))),
        false,
        None,
        None,
    )
    .unwrap()
}

#[test]
fn asking_again_before_the_daemon_joins_still_says_to_wait() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let j = Journey::new().await;
        j.talks("U-dan", BOB_HANDLE).await;
        let offered = until(&j.s.bob.endpoint, || async {
            j.counterpart(&j.s.bob).await.offered.pop()
        })
        .await;
        // Run the bridge alone. Bob has consented but has not consumed the Welcome.
        until(&j.s.member.endpoint, || async {
            j.service.round().await;
            j.read_by_the_bridge()
                .await
                .into_iter()
                .find_map(|word| match word {
                    Dialogue::PairWelcome {
                        registration,
                        space,
                        ..
                    } if registration == offered => Some(space),
                    _ => None,
                })
        })
        .await;
        assert_eq!(j.told("U-dan").len(), 1);
        j.talks("U-dan", &format!("{BOB_HANDLE} ")).await;
        let told = j.told("U-dan");
        assert_eq!(told.len(), 2);
        assert!(told[1].ends_with(NOT_IN_YET), "{told:?}");
        j.joined(&j.s.bob).await;
        assert_eq!(
            j.told_in_all("U-dan", 3).await[2],
            HAS_JOINED.replace("{handle}", BOB_HANDLE)
        );
    });
}

#[test]
fn a_platform_user_who_messages_the_bridge_gets_a_bridged_pair_with_the_counterpart() {
    world::on_large_stack(
        a_platform_user_who_messages_the_bridge_gets_a_bridged_pair_with_the_counterpart_world,
    );
}
async fn a_platform_user_who_messages_the_bridge_gets_a_bridged_pair_with_the_counterpart_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let bridge = j.s.member.principal;
    let round = j.talks("U-dan", BOB_HANDLE).await;
    let starts = round.attachments[0].starts.as_ref().unwrap();
    assert_eq!((starts.handled, starts.refused.len()), (1, 0), "{starts:?}");
    // The user is told what the bridge made, in words that never say "direct", and that nobody reads
    // there yet.
    let opening = format!(
        "Bridged conversation with U-dan through {bridge} on Slack. The bridge operator and Slack read everything here."
    );
    assert_eq!(j.told("U-dan"), [format!("{opening} {NOT_IN_YET}")]);
    // Nothing the user typed entered the space as a message.
    assert!(j.s.bridged_messages().await.is_empty());
    // Bob's daemon judges the invitation by his own consent and answers it; the bridge admits
    // him; his daemon joins.
    let report = until(&j.s.bob.endpoint, || async {
        let report = j.counterpart(&j.s.bob).await;
        (!report.offered.is_empty()).then_some(report)
    })
    .await;
    assert_eq!(report.offered.len(), 1);
    // Bob agreed and the bridge let him in. He is not there before his daemon has joined.
    let member = &j.s.member.endpoint;
    until(member, || async {
        j.service.round().await;
        let pair = member.spaces().await.unwrap().into_iter();
        for space in pair.filter(|space| *space != j.s.space) {
            let info = member.space_info(space).await.unwrap();
            if info.members.contains(&j.s.bob.principal)
                && matches!(info.kind, rtk_sdk::SpaceKind::BridgedPair { .. })
            {
                return Some(());
            }
        }
        None
    })
    .await;
    j.service.round().await;
    assert_eq!(j.told("U-dan").len(), 1);
    let pair = j.joined(&j.s.bob).await;
    // The user hears that once, by the name they gave, also from a bridge that started again.
    j.told_in_all("U-dan", 2).await;
    let joined = HAS_JOINED.replace("{handle}", BOB_HANDLE);
    let j = j.restart();
    let again = Dialogue::PairJoined {
        registration: report.offered[0],
        space: pair,
    };
    rtk_bridges::dialogue::send(&j.s.bob.endpoint, &j.s.b, j.s.space, &again)
        .await
        .unwrap();
    j.read_by_the_bridge().await;
    for _ in 0..3 {
        j.service.round().await;
    }
    assert_eq!(&j.told("U-dan")[1..], std::slice::from_ref(&joined));
    let info = j.s.bob.endpoint.space_info(pair).await.unwrap();
    assert!(matches!(
        info.kind,
        rtk_sdk::SpaceKind::BridgedPair { bridge: b, linked_principal: None, counterpart, .. }
            if b == bridge && counterpart == j.s.bob.principal
    ));
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    // A second pass finds nothing more to do, and the platform delivering the same event again
    // changes nothing.
    assert_eq!(j.counterpart(&j.s.bob).await, Default::default());
    j.talks("U-dan", BOB_HANDLE).await;
    assert_eq!(j.told("U-dan").len(), 2, "told once, nothing else created");
    assert_eq!(j.counterpart(&j.s.bob).await, Default::default());
    // Asked for once more, Bob is in already: he is not asked again, although his invitation is over.
    j.s.member
        .endpoint
        .end_invitations(pair, j.s.bob.principal)
        .await
        .unwrap();
    j.talks("U-dan", &format!("{BOB_HANDLE} ")).await;
    assert_eq!(j.told("U-dan")[1..], [joined, opening]);
    j.s.says(&j.s.bob, &j.s.b, "later than any invitation")
        .await;
    assert_eq!(j.counterpart(&j.s.bob).await, Default::default());
    // His daemon has said once that he is in, however often it looked since: the other word of it is
    // the one said above.
    let read = j.read_by_the_bridge().await.into_iter();
    let joined = read.filter(|said| matches!(said, Dialogue::PairJoined { .. }));
    assert_eq!(joined.count(), 2);
}

/// Somebody who has only the platform hears what is new there (PRD §17.6 "See updates"): a summary
/// for the channel goes into the channel, one for a private conversation only to its user, and it
/// counts in fixed words. Who shares no conversation with the bridge is told so.
#[test]
fn a_platform_user_chooses_a_summary_of_what_is_new() {
    world::on_large_stack(|| async {
        use rtk_bridges::updates::{HOURLY, NO_CONVERSATION, OFF, USAGE};
        let _serial = SERIAL.lock().await;
        let clock = OffsetClock::default();
        let s =
            Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, Terms::default()).await;
        let j = Journey::on(s).await;
        let s = &j.s;
        j.talks("U-dan", BOB_HANDLE).await;
        j.joined(&s.bob).await;
        j.told_in_all("U-dan", 2).await;
        // One event is one request, so each has words of its own.
        let ask = async |user: &str, text: &str, channel: &str| {
            let event = s.slack_command_in(user, "/updates", text, channel).await;
            j.events.0.lock().unwrap().push(event);
            j.service.round().await;
            j.told(user).pop().unwrap()
        };
        assert_eq!(ask("U-eve", "hourly", "elsewhere").await, NO_CONVERSATION);
        assert_eq!(ask("U-eve", "sometimes", "channel").await, USAGE);
        // Any reader of the channel chooses for the channel.
        assert_eq!(ask("U-dan", "hourly", "channel").await, HOURLY);
        let reply = ask("U-eve", "mentions", "channel").await;
        assert!(reply.contains("All mirrored messages still arrive"));
        assert!(reply.contains("rtk notify add") && reply.contains("sealed content"));
        s.bob_opts_in().await;
        s.says(&s.bob, &s.b, "after the summary choice").await;
        until(&s.member.endpoint, || async {
            j.service.round().await;
            j.told("channel")
                .iter()
                .any(|text| text.contains("after the summary choice"))
                .then_some(())
        })
        .await;
        assert_eq!(ask("U-eve", "hourly", "channel").await, HOURLY);
        let news = |to: &str| {
            let told = j.told(to).into_iter();
            told.filter(|text| text.starts_with("New here:"))
                .collect::<Vec<_>>()
        };
        s.says(&s.bob, &s.b, "swordfish").await;
        s.says(&s.bob, &s.b, "swordfish again").await;
        j.service.round().await;
        assert_eq!(news("channel"), [""; 0], "the hour is not over");
        s.pass_time(&clock, DurationMs::from_mins(61)).await;
        until(&s.member.endpoint, || async {
            j.service.round().await;
            (!news("channel").is_empty()).then_some(())
        })
        .await;
        assert_eq!(news("channel"), ["New here: 2–5 new messages."]);
        // Nothing of the channel reached a private conversation, and an empty hour is not told of.
        assert!(news("U-dan").is_empty() && news("U-eve").is_empty());
        s.pass_time(&clock, DurationMs::from_mins(61)).await;
        j.service.round().await;
        assert_eq!(news("channel").len(), 1);
        assert_eq!(ask("U-eve", "off", "channel").await, OFF);
        s.says(&s.bob, &s.b, "a third").await;
        s.pass_time(&clock, DurationMs::from_mins(61)).await;
        j.service.round().await;
        assert_eq!(news("channel").len(), 1);
        // From anywhere else the choice is for the conversations its author started.
        assert_eq!(ask("U-dan", "hourly", "elsewhere").await, HOURLY);
    });
}

#[test]
fn a_pairing_code_or_a_handle_that_cannot_be_reached_is_told_so_and_creates_nothing() {
    world::on_large_stack(
        a_pairing_code_or_a_handle_that_cannot_be_reached_is_told_so_and_creates_nothing_world,
    );
}
async fn a_pairing_code_or_a_handle_that_cannot_be_reached_is_told_so_and_creates_nothing_world() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    // Someone the bridge knows by handle who is not a member of this space can be reached
    // through it no more than a handle nobody holds: all three read the same to the user.
    let dave = s
        .world
        .member(
            9205,
            rtk_proto::PrincipalKind::Human,
            rtk_types::KeyCustody::PrincipalHeld,
        )
        .await;
    let mut facts = dave.facts.clone();
    facts.kt.push(
        s.world.pki.kt_handle(
            dave.endpoint
                .identity()
                .await
                .unwrap()
                .certificate
                .statement,
            "dave@test.example",
        ),
    );
    s.member.endpoint.record_principal(facts).await.unwrap();
    let j = Journey::on(s).await;
    // Pairing needs a key exchange this build does not have: its exact refusal.
    let round = j.talks("U-dan", "orbit-piano-lantern").await;
    let starts = round.attachments[0].starts.as_ref().unwrap();
    assert_eq!(starts.refused, [Outcome::CapabilityAbsent]);
    assert_eq!(j.told("U-dan"), [PAIRING_UNAVAILABLE]);
    for (index, handle) in [
        "nobody@test.example",
        "bob@elsewhere.example",
        "dave@test.example",
    ]
    .into_iter()
    .enumerate()
    {
        let round = j.talks("U-dan", handle).await;
        let starts = round.attachments[0].starts.as_ref().unwrap();
        assert_eq!(starts.refused, [Outcome::NotFound], "{handle}");
        assert_eq!(j.told("U-dan").len(), 2 + index);
        assert_eq!(j.told("U-dan").last().unwrap(), UNREACHABLE);
    }
    // No invitation reached anyone.
    assert_eq!(j.counterpart(&j.s.bob).await, Default::default());
    assert_eq!(j.counterpart(&j.s.carol).await, Default::default());
}

#[test]
fn a_user_with_an_enrolled_device_is_offered_a_direct_space_and_chooses_the_platform() {
    world::on_large_stack(
        a_user_with_an_enrolled_device_is_offered_a_direct_space_and_chooses_the_platform_world,
    );
}
async fn a_user_with_an_enrolled_device_is_offered_a_direct_space_and_chooses_the_platform_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    world::link_bob(&j.s).await;
    // The link code was the first thing the bridge said to him.
    let said = j.told("U-bob").len();
    // Bob, linked, asks to talk to Carol: nothing is created until he chooses.
    let round = j.talks("U-bob", CAROL_HANDLE).await;
    assert_eq!(
        round.attachments[0].starts.as_ref().unwrap().handled,
        1,
        "{round:?}"
    );
    let told = j.told("U-bob");
    assert_eq!(told.len(), said + 1);
    assert!(told[said].starts_with(NATIVE_OFFER), "{}", told[said]);
    assert!(told[said].contains(&format!(
        "rtk dm {} --notify slack TARGET HANDLE",
        j.s.carol.principal
    )));
    assert_eq!(j.counterpart(&j.s.carol).await, Default::default());
    // Keeping to the platform makes the pair that names the linked principal.
    j.talks("U-bob", &format!("{CAROL_HANDLE} here")).await;
    let told = j.told("U-bob");
    assert_eq!(told.len(), said + 2);
    assert!(told[said + 1].starts_with("Bridged conversation with U-bob"));
    let pair = j.joined(&j.s.carol).await;
    let info = j.s.carol.endpoint.space_info(pair).await.unwrap();
    assert!(matches!(
        info.kind,
        rtk_sdk::SpaceKind::BridgedPair { linked_principal: Some(p), .. } if p == j.s.bob.principal
    ));
}

#[test]
fn a_counterpart_who_asks_decides_in_the_airlock_and_a_deny_reaches_the_user_as_unreachable() {
    world::on_large_stack(
        a_counterpart_who_asks_decides_in_the_airlock_and_a_deny_reaches_the_user_as_unreachable_world,
    );
}
async fn a_counterpart_who_asks_decides_in_the_airlock_and_a_deny_reaches_the_user_as_unreachable_world()
 {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let pki = &j.s.world.pki;
    // Carol asks about contact, from a bridge or otherwise; Bob denies contact through a bridge.
    // A manifest only ever narrows: her allowance becomes an ask, and his gains a deny.
    j.s.carol
        .narrow_consent(
            pki,
            vec![contact(ConsentSubject::Anyone, ConsentDecision::Ask, pki)],
            &[
                ConsentAction::Admission,
                ConsentAction::Dispatch,
                ConsentAction::Wake,
            ],
        )
        .await;
    also(
        &j.s.bob,
        contact(ConsentSubject::ViaBridge, ConsentDecision::Deny, pki),
    )
    .await;
    j.talks("U-dan", CAROL_HANDLE).await;
    j.talks("U-eve", BOB_HANDLE).await;
    // Bob's consent declines; the bridge tells Eve only that he cannot be reached.
    let report = until(&j.s.bob.endpoint, || async {
        let report = j.counterpart(&j.s.bob).await;
        (!report.declined.is_empty()).then_some(report)
    })
    .await;
    assert_eq!(report.declined.len(), 1);
    until(&j.s.member.endpoint, || async {
        j.service.round().await;
        j.told("U-eve")
            .contains(&UNREACHABLE.to_owned())
            .then_some(())
    })
    .await;
    // Asking again says the same, and asks him nothing.
    j.talks("U-eve", &format!("{BOB_HANDLE} ")).await;
    assert_eq!(j.told("U-eve")[1..], [UNREACHABLE, UNREACHABLE]);
    // Carol's consent holds the invitation in her airlock; nothing is offered until she decides.
    let held = until(&j.s.carol.endpoint, || async {
        let report = j.counterpart(&j.s.carol).await;
        (!report.held.is_empty()).then_some(report)
    })
    .await;
    assert_eq!(held.held.len(), 1);
    assert_eq!(j.counterpart(&j.s.carol).await, Default::default());
    let pair = j.s.carol.endpoint.airlock().await.unwrap().remove(0).space;
    // Two invitations for one pair do not displace each other: the last one is before her, once.
    let bridge = &j.s.member.endpoint;
    let another = Dialogue::PairInvitation {
        registration: held.held[0],
        space: pair,
        invitation: bridge.invite(pair, j.s.carol.principal).await.unwrap(),
    };
    rtk_bridges::dialogue::send(bridge, &j.s.m, j.s.space, &another)
        .await
        .unwrap();
    until(&j.s.carol.endpoint, || async {
        let report = j.counterpart(&j.s.carol).await;
        (report.held == held.held).then_some(())
    })
    .await;
    assert_eq!(j.counterpart(&j.s.carol).await, Default::default());
    assert_eq!(j.s.carol.endpoint.airlock().await.unwrap().len(), 1);
    sdk::accept_from_airlock(&j.s.carol, pair).await;
    // Her accepted consent is sent to the bridge by her daemon's next pass, and she joins.
    assert_eq!(j.joined(&j.s.carol).await, pair);
}

#[test]
fn the_bridge_says_what_it_would_create_before_it_creates_anything() {
    world::on_large_stack(says_first_world);
}

async fn says_first_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    // The bridge stops once it has told the user and before it creates the pair.
    rtk_env::failpoints::set("bridge.start.said", rtk_env::failpoints::Action::Error);
    let round = j.talks("U-dan", BOB_HANDLE).await;
    rtk_env::failpoints::remove("bridge.start.said");
    let starts = round.attachments[0].starts.as_ref().unwrap();
    assert_eq!(starts.deferred, Some(Outcome::JournalUnavailable));
    assert_eq!(j.told("U-dan").len(), 1, "the user has been told");
    assert_eq!(
        j.counterpart(&j.s.bob).await,
        Default::default(),
        "and nothing has been created: no one was asked"
    );
    // The next round finishes the request without telling the user again.
    j.service.round().await;
    assert_eq!(j.told("U-dan").len(), 1);
    let report = until(&j.s.bob.endpoint, || async {
        let report = j.counterpart(&j.s.bob).await;
        (!report.offered.is_empty()).then_some(report)
    })
    .await;
    assert_eq!(report.offered.len(), 1);
}

/// The broker is slow while Bob's invitation goes out, and he agrees before the bridge tries Dan's
/// request again. Dan, who was told to wait, still hears that Bob is in, once.
#[test]
fn whoever_was_told_to_wait_hears_of_the_joining_after_a_slow_broker() {
    world::on_large_stack(slow_broker_world);
}

async fn slow_broker_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    j.cut_off(true);
    let round = j.talks("U-dan", BOB_HANDLE).await;
    let starts = round.attachments[0].starts.as_ref().unwrap();
    assert_eq!(starts.deferred, Some(Outcome::DurablyQueued));
    let told = j.told("U-dan");
    assert!(told.len() == 1 && told[0].ends_with(NOT_IN_YET), "{told:?}");
    j.cut_off(false);
    until(&j.s.bob.endpoint, || async {
        let report = j.counterpart(&j.s.bob).await;
        (!report.offered.is_empty()).then_some(())
    })
    .await;
    j.joined(&j.s.bob).await;
    let joined = HAS_JOINED.replace("{handle}", BOB_HANDLE);
    assert_eq!(j.told_in_all("U-dan", 2).await[1..], [joined]);
    for _ in 0..2 {
        j.service.round().await;
    }
    assert_eq!(j.told("U-dan").len(), 2);
}

/// The broker refuses the admission for good. The consent it was begun with is used up: the bridge
/// does not try it again, says that nobody is reached, and invites anew once it is asked.
#[test]
fn a_refused_admission_ends_the_consent_it_was_begun_with() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let j = Journey::new().await;
        j.talks("U-dan", BOB_HANDLE).await;
        until(&j.s.bob.endpoint, || async {
            j.counterpart(&j.s.bob).await.offered.pop()
        })
        .await;
        j.read_by_the_bridge().await;
        let pair = *j.invited_pairs().await.values().next().unwrap();
        let point = "bridge.pair.begun";
        rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        let round = j.service.round().await;
        rtk_env::failpoints::remove(point);
        let report = round.attachments[0].dialogue.as_ref().unwrap();
        assert_eq!(report.waiting, [Outcome::JournalUnavailable]);
        let bridge = &j.s.member.endpoint;
        bridge
            .refuse_commit(pair, Outcome::PolicyInputStale)
            .await
            .unwrap();
        // The invitation is over before Dan hears of it: if the bridge stops in between, whoever
        // still holds it cannot come into what he was told nobody reaches.
        let read = j.read_by_the_bridge().await;
        let invitation = read
            .into_iter()
            .rev()
            .find_map(|said| match said {
                Dialogue::PairInvitation { invitation, .. } => Some(invitation),
                _ => None,
            })
            .unwrap();
        assert!(bridge.invitation_is_open(&invitation).await.unwrap());
        let point = "bridge.pair.given_up";
        rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        let round = j.service.round().await;
        rtk_env::failpoints::remove(point);
        let report = round.attachments[0].dialogue.as_ref().unwrap();
        assert!(!report.waiting.is_empty() && report.refused.is_empty());
        assert!(!bridge.invitation_is_open(&invitation).await.unwrap());
        let unreachable = rtk_bridges::start::UNREACHABLE;
        assert!(!j.told("U-dan").iter().any(|told| told == unreachable));
        let round = j.service.round().await;
        let report = round.attachments[0].dialogue.as_ref().unwrap();
        assert_eq!(report.refused, [Outcome::NotAdmitted]);
        for _ in 0..2 {
            let round = j.service.round().await;
            let report = round.attachments[0].dialogue.as_ref().unwrap();
            assert!(report.waiting.is_empty() && report.refused.is_empty());
        }
        let bob = j.s.bob.principal;
        let inside = bridge.space_info(pair).await.unwrap();
        assert!(!inside.members.contains(&bob));
        assert_eq!(
            j.told("U-dan").last().unwrap(),
            rtk_bridges::start::UNREACHABLE
        );
        j.talks("U-dan", &format!("{BOB_HANDLE} ")).await;
        assert_eq!(j.joined(&j.s.bob).await, pair);
    });
}

/// Bob agrees on one device, and that device leaves the space where it would find its Welcome. Dan
/// is told that Bob is not reached. Once Dan asks again, the device is out of the pair, and Bob
/// comes in on the one he has now.
#[test]
fn a_device_that_left_before_its_welcome_makes_room_for_another() {
    world::on_large_stack(stranded_device_world);
}

async fn stranded_device_world() {
    let _serial = SERIAL.lock().await;
    let mut j = Journey::new().await;
    let base = &mut j.s.base;
    let mut phone = base.bob.link_device(&base.world.pki, 9403).await;
    let identity = phone.endpoint.identity().await.unwrap();
    let named = base.world.pki.kt_named(
        identity.certificate.statement,
        BOB_HANDLE,
        rtk_kt::HandleStatus::Active,
    );
    phone.facts.kt.push(named);
    let s = &j.s;
    s.world.register(&s.bob).await;
    let client = s.admits(&s.alice, s.space, &phone, &[]).await;
    for member in [&s.bob, &s.carol, &s.member] {
        until(&member.endpoint, || async {
            let here = member.endpoint.space_info(s.space).await.unwrap();
            here.devices.contains(&phone.device).then_some(())
        })
        .await;
        world::acknowledge_pending(member, s.space).await;
    }
    j.talks("U-dan", BOB_HANDLE).await;
    until(&s.bob.endpoint, || async {
        j.counterpart(&s.bob).await.offered.pop()
    })
    .await;
    j.read_by_the_bridge().await;
    let pair = *j.invited_pairs().await.values().next().unwrap();
    // The bridge has begun to admit the device that agreed when that device leaves.
    let point = "bridge.pair.begun";
    rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
    let round = j.service.round().await;
    rtk_env::failpoints::remove(point);
    let report = round.attachments[0].dialogue.as_ref().unwrap();
    assert_eq!(report.waiting, [Outcome::JournalUnavailable]);
    s.world
        .remove((&s.alice, &s.a), s.space, s.bob.device)
        .await;
    let bridge = &s.member.endpoint;
    until(bridge, || async {
        let here = bridge.space_info(s.space).await.unwrap();
        (!here.devices.contains(&s.bob.device)).then_some(())
    })
    .await;
    until(bridge, || async {
        j.service.round().await;
        let told = j.told("U-dan");
        (told.last().unwrap() == UNREACHABLE).then_some(())
    })
    .await;
    let inside = bridge.space_info(pair).await.unwrap();
    assert!(inside.devices.contains(&s.bob.device));

    j.talks("U-dan", &format!("{BOB_HANDLE} ")).await;
    let dir = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("phone.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let joined = until(&phone.endpoint, || async {
        j.service.round().await;
        let served = principal::serve_pairs(
            &phone.endpoint,
            &client,
            &store,
            s.space,
            s.member.principal,
        );
        served.await.unwrap().joined.pop()
    })
    .await;
    assert_eq!(joined, pair);
    let inside = bridge.space_info(pair).await.unwrap();
    assert_eq!(inside.devices, [s.member.device, phone.device].into());
    until(bridge, || async {
        j.service.round().await;
        let told = j.told("U-dan");
        (*told.last().unwrap() == HAS_JOINED.replace("{handle}", BOB_HANDLE)).then_some(())
    })
    .await;
}

/// The bridge stops after it made a pair's space and before it kept which one that is. The next try
/// uses that space, and no empty one is left.
#[test]
fn a_pair_cut_off_while_it_was_made_leaves_no_empty_space() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let j = Journey::new().await;
        let bridge = &j.s.member.endpoint;
        let before = bridge.spaces().await.unwrap().len();
        let point = "bridge.pair.before_registration";
        rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        j.talks("U-dan", BOB_HANDLE).await;
        rtk_env::failpoints::remove(point);
        assert_eq!(bridge.spaces().await.unwrap().len(), before + 1);
        j.talks("U-dan", &format!("{BOB_HANDLE} ")).await;
        j.joined(&j.s.bob).await;
        assert_eq!(bridge.spaces().await.unwrap().len(), before + 1);
    });
}

/// A conversation that is over says nothing about the next one with the same person: Dan reads that
/// Bob is not in yet, and then that he is.
#[test]
fn asking_after_a_conversation_is_over_starts_another_and_says_so() {
    world::on_large_stack(another_conversation_world);
}

async fn another_conversation_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    j.talks("U-dan", BOB_HANDLE).await;
    let first = j.joined(&j.s.bob).await;
    let told = j.told_in_all("U-dan", 2).await;
    let leaving = j.s.member.endpoint.request_space_leave(first).await;
    leaving.unwrap();
    j.talks("U-dan", &format!("{BOB_HANDLE} ")).await;
    let second = j.joined(&j.s.bob).await;
    assert_ne!(first, second);
    assert_eq!(
        j.told_in_all("U-dan", 4).await,
        [told.clone(), told].concat()
    );
}

/// The log says whose a name is, and the bridge reads it by itself: never because somebody asked, and
/// a few members at a time.
#[test]
fn a_name_leads_to_whoever_the_log_gives_it() {
    world::on_large_stack(whose_name_world);
}
async fn whose_name_world() {
    use rtk_kt::HandleStatus::{Active, Retired};
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, Terms::default()).await;
    let j = Journey::on(s).await;
    let (s, pki) = (&j.s, &j.s.world.pki);
    let certificate = async |who: &sdk::Member| {
        let own = who.endpoint.identity().await.unwrap();
        own.certificate.statement
    };
    let (bob, carol) = (certificate(&s.bob).await, certificate(&s.carol).await);
    let questions = || s.log.seen.lock().unwrap().len();
    // The same words of the same user would be the same event, which counts once.
    let blanks = std::cell::Cell::new(0);
    let told = async |handle: &str| {
        blanks.set(blanks.get() + 1);
        let before = questions();
        j.talks("U-dan", &format!("{handle}{}", " ".repeat(blanks.get())))
            .await;
        assert_eq!(
            questions(),
            before,
            "the log does not learn who is asked for"
        );
        j.told("U-dan").last().unwrap().clone()
    };
    let later = async || {
        // The log is asked for the same member again after a pause, once its word is half an hour old.
        s.pass_time(&clock, DurationMs::from_mins(31)).await;
        s.bridge_reads_the_log().await;
    };

    // Bob gives his name up.
    pki.kt_named(bob.clone(), BOB_HANDLE, Retired);
    later().await;
    assert_eq!(told(BOB_HANDLE).await, UNREACHABLE);
    // It is given to Carol, and at first still to Bob too: then nobody is asked, and the operator reads why.
    pki.kt_named(bob.clone(), BOB_HANDLE, Active);
    pki.kt_named(carol, BOB_HANDLE, Active);
    later().await;
    {
        let shown = shown::Shown::default();
        let _guard = tracing::subscriber::set_default(shown.clone());
        assert_eq!(told(BOB_HANDLE).await, UNREACHABLE);
        assert_eq!(shown.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
    assert!(j.read_by_the_bridge().await.is_empty(), "nobody was asked");
    // Then it is hers alone.
    pki.kt_named(bob, BOB_HANDLE, Retired);
    later().await;
    assert!(told(BOB_HANDLE).await.contains(NOT_IN_YET));
    let asked = j.read_by_the_bridge().await;
    let invitees: Vec<_> = asked
        .iter()
        .filter_map(|said| match said {
            Dialogue::PairInvitation { invitation, .. } => Some(invitation.statement.invitee),
            _ => None,
        })
        .collect();
    assert_eq!(invitees, [s.carol.principal]);

    // The bridge was away. What it says of somebody who exists and of nobody is the same.
    s.pass_time(&clock, DurationMs::from_hours(2)).await;
    for handle in [CAROL_HANDLE, "nobody@test.example", "bob@elsewhere.example"] {
        assert_eq!(told(handle).await, NOT_KNOWN_YET);
    }
    s.bridge_reads_the_log().await;
    // A name of another organization is nobody's here, whatever the log says.
    assert_eq!(told("bob@elsewhere.example").await, UNREACHABLE);
    assert_eq!(told("nobody@test.example").await, UNREACHABLE);
}

/// Somebody is found by the name they were just given, although the bridge had read the log's word of
/// them only a moment before that.
#[test]
fn a_name_given_after_the_bridge_read_the_log_leads_to_whoever_has_it() {
    world::on_large_stack(|| found_by_a_new_name(true));
}
#[test]
fn a_name_given_before_the_bridge_read_the_log_leads_to_whoever_has_it() {
    world::on_large_stack(|| found_by_a_new_name(false));
}
async fn found_by_a_new_name(read_before: bool) {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, Terms::default()).await;
    let j = Journey::on(s).await;
    let s = &j.s;
    let carol = s.carol.endpoint.identity().await.unwrap();
    let carol = carol.certificate.statement;
    let named = || {
        let active = rtk_kt::HandleStatus::Active;
        s.world.pki.kt_named(carol, "new@test.example", active)
    };
    s.pass_time(&clock, DurationMs::from_mins(31)).await;
    if read_before {
        s.bridge_reads_the_log().await;
        named();
    } else {
        named();
        s.bridge_reads_the_log().await;
    }
    s.pass_time(&clock, DurationMs::from_mins(2)).await;
    s.bridge_watches_the_log().await;
    s.bridge_reads_the_log().await;
    j.talks("U-dan", "new@test.example").await;
    let told = j.told("U-dan");
    assert!(told[0].contains(NOT_IN_YET), "{told:?}");
}

/// What the others pass on of a newcomer was read when they read it, however late it arrives.
#[test]
fn an_entry_passed_on_from_before_the_name_does_not_count_as_the_newest() {
    world::on_large_stack(passed_on_world);
}
async fn passed_on_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let s = &j.s;
    let late = s.enrolls_late(9206).await;
    let own = late.endpoint.identity().await.unwrap();
    let active = rtk_kt::HandleStatus::Active;
    let own = own.certificate.statement;
    s.world.pki.kt_named(own, "late@test.example", active);
    s.bridge_watches_the_log().await;
    // Only now does the bridge meet them, by an entry from before the name.
    s.admits(&s.alice, s.space, &late, &[]).await;
    world::acknowledge_pending(&s.alice, s.space).await;
    sdk::eventually(&s.member.endpoint, || async {
        let info = s.member.endpoint.space_info(s.space).await.unwrap();
        info.members.len() == 5
    })
    .await;
    j.talks("U-dan", "late@test.example").await;
    assert_eq!(j.told("U-dan"), [NOT_KNOWN_YET]);
    s.bridge_reads_the_log().await;
    j.talks("U-dan", "late@test.example ").await;
    let told = j.told("U-dan");
    assert!(told[1].contains(NOT_IN_YET), "{told:?}");
}

/// When the log has grown, the bridge does not know whose a name is until it has read it again. It
/// says so in the same words to whoever asks for somebody it knows to be out of reach.
#[test]
fn a_grown_log_tells_nobody_which_names_exist() {
    world::on_large_stack(grown_log_world);
}
async fn grown_log_world() {
    use rtk_kt::HandleStatus::{Active, Retired};
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, Terms::default()).await;
    let j = Journey::on(s).await;
    let (s, pki) = (&j.s, &j.s.world.pki);
    let certificate = async |who: &sdk::Member| {
        let own = who.endpoint.identity().await.unwrap();
        own.certificate.statement
    };
    let (alice, bob, carol) = (
        certificate(&s.alice).await,
        certificate(&s.bob).await,
        certificate(&s.carol).await,
    );
    let deny = contact(ConsentSubject::ViaBridge, ConsentDecision::Deny, pki);
    also(&s.bob, deny).await;
    j.talks("U-eve", BOB_HANDLE).await;
    until(&s.member.endpoint, || async {
        j.counterpart(&s.bob).await;
        j.service.round().await;
        let told = j.told("U-eve");
        (told.last().unwrap() == UNREACHABLE).then_some(())
    })
    .await;
    // The same words of the same user would be the same event, which counts once.
    let blanks = std::cell::Cell::new(0);
    let told = async |handle: &str| {
        blanks.set(blanks.get() + 1);
        let asked = format!("{handle}{}", " ".repeat(blanks.get()));
        j.talks("U-eve", &asked).await;
        j.told("U-eve").last().unwrap().clone()
    };
    // Alice and Carol have one name between them.
    for one in [alice, carol.clone()] {
        pki.kt_named(one, "twice@test.example", Active);
    }
    let out_of_reach = [BOB_HANDLE, "twice@test.example", "nobody@test.example"];
    let reads = async || {
        s.pass_time(&clock, DurationMs::from_mins(2)).await;
        s.bridge_watches_the_log().await;
        s.bridge_reads_the_log().await;
    };
    reads().await;
    for handle in out_of_reach {
        assert_eq!(told(handle).await, UNREACHABLE, "{handle}");
    }
    pki.kt_named(carol.clone(), "carol@test.example", Active);
    s.bridge_watches_the_log().await;
    for handle in out_of_reach {
        assert_eq!(told(handle).await, NOT_KNOWN_YET, "{handle}");
    }
    reads().await;
    assert!(told("carol@test.example").await.contains(NOT_IN_YET));
    // A name taken away stops counting as soon as one that is given begins to.
    pki.kt_named(carol, "carol@test.example", Retired);
    pki.kt_named(bob, BOB_HANDLE, Retired);
    reads().await;
    assert_eq!(told("carol@test.example").await, UNREACHABLE);
}

/// Whoever had a name does not go on being asked for because the log does not answer for them.
#[test]
fn a_former_holder_whose_lookup_fails_is_not_invited() {
    world::on_large_stack(|| former_holder_world(false));
}
#[test]
fn a_name_given_on_leads_to_the_new_holder_although_the_old_ones_lookup_fails() {
    world::on_large_stack(|| former_holder_world(true));
}
async fn former_holder_world(given_on: bool) {
    use rtk_kt::HandleStatus::{Active, Retired};
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, Terms::default()).await;
    let j = Journey::on(s).await;
    let (s, pki) = (&j.s, &j.s.world.pki);
    let bob = s.bob.endpoint.identity().await.unwrap();
    let carol = s.carol.endpoint.identity().await.unwrap();
    pki.kt_named(bob.certificate.statement, BOB_HANDLE, Retired);
    if given_on {
        pki.kt_named(carol.certificate.statement, BOB_HANDLE, Active);
    }
    s.pass_time(&clock, DurationMs::from_mins(6)).await;
    s.bridge_watches_the_log().await;
    let (answers, lost) = (pki.kt_answers(), s.bob.principal);
    let asked_for = rtk_sdk::kt_lookup_request(lost).unwrap();
    let answer = move |seen: &platform::Seen, _| match seen.body == asked_for {
        true => (503, Vec::new()),
        false => answers(&seen.path, &seen.body),
    };
    let log = platform::HttpsFake::with(&s.log_ca, Arc::new(answer)).await;
    let source = rtk_sdk::KtSource {
        network: sdk::loopback_network(&s.log_ca, pki.clock.clone(), &[log.port]),
        broker: log.origin(),
    };
    let bridge = &s.member.endpoint;
    bridge
        .keep_member_lookups(&source, &[s.space])
        .await
        .unwrap();
    j.talks("U-dan", BOB_HANDLE).await;
    let told = j.told("U-dan");
    let asked = j.read_by_the_bridge().await;
    let invitees: Vec<_> = asked
        .iter()
        .filter_map(|said| match said {
            Dialogue::PairInvitation { invitation, .. } => Some(invitation.statement.invitee),
            _ => None,
        })
        .collect();
    if given_on {
        assert!(told[0].contains(NOT_IN_YET), "{told:?}");
        assert_eq!(invitees, [s.carol.principal]);
    } else {
        assert_eq!(told, [NOT_KNOWN_YET]);
        assert_eq!(invitees, []);
    }
}

/// While the log grows all the time, people stay reachable by what it said of them a moment ago.
#[test]
fn a_name_read_a_moment_ago_counts_although_the_log_has_grown() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let j = Journey::new().await;
        let alice = j.s.alice.endpoint.identity().await.unwrap();
        let active = rtk_kt::HandleStatus::Active;
        let pki = &j.s.world.pki;
        pki.kt_named(alice.certificate.statement, "alice@test.example", active);
        j.s.bridge_watches_the_log().await;
        j.talks("U-dan", BOB_HANDLE).await;
        let told = j.told("U-dan");
        assert!(told[0].contains(NOT_IN_YET), "{told:?}");
    });
}

/// Somebody who could open a direct space on a device of their own hears no more of a no than others.
#[test]
fn a_linked_user_cannot_tell_a_no_from_a_name_nobody_has() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let j = Journey::new().await;
        world::link_bob(&j.s).await;
        let pki = &j.s.world.pki;
        let deny = contact(ConsentSubject::ViaBridge, ConsentDecision::Deny, pki);
        also(&j.s.carol, deny).await;
        j.talks("U-bob", &format!("{CAROL_HANDLE} here")).await;
        until(&j.s.member.endpoint, || async {
            j.counterpart(&j.s.carol).await;
            j.service.round().await;
            (j.told("U-bob").last().unwrap() == UNREACHABLE).then_some(())
        })
        .await;
        let said = j.told("U-bob").len();
        let nobody = "nobody@test.example";
        for ask in [CAROL_HANDLE, nobody] {
            j.talks("U-bob", ask).await;
            j.talks("U-bob", &format!("{ask} here ")).await;
        }
        assert_eq!(j.told("U-bob")[said..], [UNREACHABLE; 4]);
    });
}

/// A large space is not asked about in one go.
#[test]
fn the_log_is_asked_for_a_few_members_at_a_time() {
    world::on_large_stack(a_few_at_a_time_world);
}
async fn a_few_at_a_time_world() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, Terms::default()).await;
    s.adopted().await;
    // With Alice, Bob and Carol eleven others.
    let mut late = Vec::new();
    for seed in 9300..9308 {
        let others: Vec<_> = late.iter().map(|(member, _)| member).collect();
        let joined = s.joins_late(s.space, seed, &others).await;
        world::acknowledge_pending(&s.alice, s.space).await;
        late.push(joined);
    }
    sdk::eventually(&s.member.endpoint, || async {
        let info = s.member.endpoint.space_info(s.space).await.unwrap();
        info.members.len() == 12
    })
    .await;
    s.pass_time(&clock, DurationMs::from_hours(2)).await;
    let bridge = &s.member.endpoint;
    let asked = async |log: &platform::HttpsFake, source: &rtk_sdk::KtSource| {
        let before = log.seen.lock().unwrap().len();
        bridge
            .keep_member_lookups(source, &[s.space])
            .await
            .unwrap();
        let seen = log.seen.lock().unwrap();
        let lookups = seen[before..]
            .iter()
            .filter(|seen| seen.path == rtk_sdk::KT_LOOKUP_PATH);
        lookups.count()
    };
    // One that answers nothing useful is left alone for a minute.
    let failing = platform::HttpsFake::with(&s.log_ca, Arc::new(|_, _| (503, Vec::new()))).await;
    let nothing = rtk_sdk::KtSource {
        network: sdk::loopback_network(&s.log_ca, s.world.pki.clock.clone(), &[failing.port]),
        broker: failing.origin(),
    };
    for questions in [8, 3, 0] {
        assert_eq!(asked(&failing, &nothing).await, questions);
    }
    s.pass_time(&clock, DurationMs::from_mins(1)).await;
    let source = s.log();
    for questions in [8, 3, 0] {
        assert_eq!(asked(&s.log, &source).await, questions);
    }
    // Later they are read again only if the log has grown.
    let grows = async || {
        s.pass_time(&clock, DurationMs::from_mins(1)).await;
        let bob = s.bob.endpoint.identity().await.unwrap();
        let active = rtk_kt::HandleStatus::Active;
        let bob = bob.certificate.statement;
        s.world.pki.kt_named(bob, BOB_HANDLE, active);
        s.bridge_watches_the_log().await;
    };
    s.pass_time(&clock, DurationMs::from_mins(1)).await;
    s.bridge_watches_the_log().await;
    assert_eq!(asked(&s.log, &source).await, 0);
    grows().await;
    for questions in [8, 3, 0] {
        assert_eq!(asked(&s.log, &source).await, questions);
    }
    // A broker that has answered this address too often is left to those who cannot wait.
    let refuses: platform::HttpsFake = platform::HttpsFake::with(
        &s.log_ca,
        Arc::new(|_, _| (429, rtk_net::fetch::KT_ADDRESS_LIMIT.to_vec())),
    )
    .await;
    let limited = rtk_sdk::KtSource {
        network: sdk::loopback_network(&s.log_ca, s.world.pki.clock.clone(), &[refuses.port]),
        broker: refuses.origin(),
    };
    grows().await;
    assert_eq!(asked(&refuses, &limited).await, 8);
    grows().await;
    assert_eq!(asked(&s.log, &source).await, 0);
    s.pass_time(&clock, DurationMs::from_mins(5)).await;
    for questions in [8, 3, 0] {
        assert_eq!(asked(&s.log, &source).await, questions);
    }
    // What grows too old is asked for all the same.
    s.pass_time(&clock, DurationMs::from_mins(31)).await;
    assert_eq!(asked(&refuses, &limited).await, 8);
    assert_eq!(asked(&s.log, &source).await, 3);
}

/// An invitation nobody took ends after two weeks. Whoever asks again is not left with an empty
/// conversation: the counterpart is asked again, into the same one, unless they said no.
#[test]
fn asking_again_after_an_invitation_ended_invites_again_unless_the_counterpart_declined() {
    world::on_large_stack(asks_again_world);
}

async fn asks_again_world() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    // The attachment outlives the invitations.
    let terms = Terms {
        hours: 25 * 24,
        ..Default::default()
    };
    let s = Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, terms).await;
    let j = Journey::on(s).await;
    let (bob, carol, pki) = (&j.s.bob, &j.s.carol, &j.s.world.pki);
    let ask = contact(ConsentSubject::Anyone, ConsentDecision::Ask, pki);
    let actions = [
        ConsentAction::Admission,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    carol.narrow_consent(pki, vec![ask], &actions).await;
    // Everybody the bridge has asked hears of it.
    let hears = async |who: &sdk::Member| {
        until(&who.endpoint, || async {
            let report = j.counterpart(who).await;
            (report != Default::default()).then_some(report)
        })
        .await
    };
    // The same words of the same user would be the same event, which counts once.
    let blanks = std::cell::Cell::new(0);
    let again = |handle: &str| {
        blanks.set(blanks.get() + 1);
        format!("{handle}{}", " ".repeat(blanks.get()))
    };
    let held = async || carol.endpoint.airlock().await.unwrap().pop();
    j.talks("U-dan", BOB_HANDLE).await;
    j.talks("U-dan", CAROL_HANDLE).await;
    j.talks("U-eve", CAROL_HANDLE).await;
    // Her daemon first runs days later. What it holds for her ends with the invitation all the same.
    j.s.pass_time(&clock, DurationMs::from_days(5)).await;
    assert_eq!(hears(carol).await.held.len(), 2);
    // Asking again before the end asks nobody twice.
    j.talks("U-eve", &again(CAROL_HANDLE)).await;
    assert_eq!(j.counterpart(carol).await, Default::default());
    // Bob agrees, and the bridge does not get to it.
    let offered = hears(bob).await.offered;
    assert_eq!(offered.len(), 1);
    // Carol leaves one undecided and declines one, and her daemon does not get to that before the
    // invitation ends.
    let declined = held().await.unwrap().space;
    carol.endpoint.decline_from_airlock(declined).await.unwrap();
    let undecided = held().await.unwrap().space;

    j.s.pass_time(&clock, DurationMs::from_days(10)).await;
    // Nobody can accept it any more, so it is not before her either.
    assert!(held().await.is_none());
    // Nobody knows any more whose the names are, and Dan is told so. Then the bridge reads the log.
    j.talks("U-dan", &again(BOB_HANDLE)).await;
    assert_eq!(j.told("U-dan").last().unwrap(), NOT_KNOWN_YET);
    j.s.bridge_reads_the_log().await;
    // The broker does not answer while the new invitation goes out, and the request is tried again.
    j.cut_off(true);
    let round = j.talks("U-dan", &again(BOB_HANDLE)).await;
    let starts = round.attachments[0].starts.as_ref().unwrap();
    assert_eq!(starts.deferred, Some(Outcome::DurablyQueued));
    j.cut_off(false);
    j.talks("U-dan", &again(CAROL_HANDLE)).await;
    j.talks("U-eve", &again(CAROL_HANDLE)).await;
    let mut invited = Vec::new();
    for said in j.read_by_the_bridge().await {
        if let Dialogue::PairInvitation { invitation, .. } = said
            && invitation.statement.invitee == bob.principal
            && !invited.contains(&invitation)
        {
            invited.push(invitation);
        }
    }
    assert_eq!(invited.len(), 2, "one that ended, and one new one");
    // He agrees again. (MLS reads the machine's own clock and takes no key made after the leap, so
    // nobody comes in here.)
    assert_eq!(hears(bob).await.offered, offered);
    // The pair is served for a whole term again.
    let registration = j.s.bridge.registration(offered[0]).await.unwrap();
    let left = registration.config().expires.as_millis() - j.s.member.endpoint.now().as_millis();
    assert!(left > DurationMs::from_days(29).as_millis(), "{left}");
    // Only the one she left undecided is before her again.
    assert_eq!(hears(carol).await.held.len(), 1);
    assert_eq!(j.counterpart(carol).await, Default::default());
    let again = carol.endpoint.airlock().await.unwrap();
    let again: Vec<_> = again.into_iter().map(|item| item.space).collect();
    assert_eq!(again, [undecided]);
    assert_ne!(undecided, declined);
}

#[test]
fn only_the_counterpart_can_decline_a_pair_made_for_it() {
    world::on_large_stack(only_the_counterpart_world);
}

async fn only_the_counterpart_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let bridge = j.s.member.principal;
    j.talks("U-dan", BOB_HANDLE).await;
    let (registration, pair, _) = until(&j.s.carol.endpoint, || async {
        principal::pair_invitations(&j.s.bob.endpoint, j.s.space, bridge)
            .await
            .unwrap()
            .pop()
    })
    .await;
    // Carol, who is not the counterpart, says that Bob declined, and that he joined. Bob says that he
    // joined and did not.
    let declined = Dialogue::PairDeclined {
        registration,
        space: pair,
    };
    let joined = Dialogue::PairJoined {
        registration,
        space: pair,
    };
    for (who, client, said) in [
        (&j.s.carol, &j.s.c, &declined),
        (&j.s.carol, &j.s.c, &joined),
        (&j.s.bob, &j.s.b, &joined),
    ] {
        rtk_bridges::dialogue::send(&who.endpoint, client, j.s.space, said)
            .await
            .unwrap();
    }
    let refused = Mutex::new(Vec::new());
    until(&j.s.member.endpoint, || async {
        let round = j.service.round().await;
        let mut refused = refused.lock().unwrap();
        refused.extend(
            round.attachments[0]
                .dialogue
                .as_ref()
                .unwrap()
                .refused
                .clone(),
        );
        (refused.len() == 3).then_some(())
    })
    .await;
    assert_eq!(
        *refused.lock().unwrap(),
        [
            Outcome::PolicyDenied,
            Outcome::PolicyDenied,
            Outcome::NotAdmitted
        ]
    );
    assert_eq!(
        j.told("U-dan").len(),
        1,
        "none of it tells the user anything"
    );
}

/// Many accounts on the platform cannot fill a person's airlock, and whom they refused does not come back.
#[test]
fn a_bridge_puts_only_so_many_strangers_before_a_person_at_once() {
    world::on_large_stack(many_strangers_world);
}
async fn many_strangers_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let (carol, pki) = (&j.s.carol, &j.s.world.pki);
    let ask = contact(ConsentSubject::Anyone, ConsentDecision::Ask, pki);
    let actions = [
        ConsentAction::Admission,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    carol.narrow_consent(pki, vec![ask], &actions).await;
    for user in 0..18 {
        let user = format!("U-{user}");
        j.talks(&user, CAROL_HANDLE).await;
        assert!(j.told(&user).last().unwrap().contains(NOT_IN_YET));
    }
    let sent = j.s.member.endpoint.space_info(j.s.space).await.unwrap();
    until(&carol.endpoint, || async {
        let read = carol.endpoint.space_info(j.s.space).await.unwrap().cursor;
        (read >= sent.cursor).then_some(())
    })
    .await;
    assert_eq!(j.counterpart(carol).await.held.len(), 16);
    // The other two wait and hold up nothing.
    assert_eq!(j.counterpart(carol).await, Default::default());
    // What her rules decide needs no place, so it does not wait behind the other one.
    let mut pairs = j.invited_pairs().await;
    let waiting = carol.endpoint.airlock().await.unwrap();
    pairs.retain(|_, pair| waiting.iter().all(|item| item.space != *pair));
    let (last, pair) = pairs.pop_last().unwrap();
    assert_eq!(pairs.len(), 1);
    also(carol, no_contact_in(pair)).await;
    assert_eq!(j.counterpart(carol).await.declined, [last]);
    let before = carol.endpoint.airlock().await.unwrap();
    assert_eq!(before.len(), 16);
    let refused = before[0].space;
    carol.endpoint.decline_from_airlock(refused).await.unwrap();
    until(&carol.endpoint, || async {
        (j.counterpart(carol).await.held.len() == 1).then_some(())
    })
    .await;
    let after = carol.endpoint.airlock().await.unwrap();
    assert_eq!(after.len(), 16);
    assert!(after.iter().all(|item| item.space != refused));
}

/// What finds no place costs only so much in one pass, and each has its turn: the last of many is
/// decided in the next one.
#[test]
fn invitations_that_find_no_place_take_turns() {
    world::on_large_stack(turns_world);
}
async fn turns_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let (bridge, carol, pki) = (&j.s.member, &j.s.carol, &j.s.world.pki);
    world::is_asked(carol, pki).await;
    let held = world::group_invitations_held(bridge, carol, pki, 16).await;
    assert_eq!(held, 16, "every place is taken");
    for user in 0..6 {
        j.talks(&format!("U-{user}"), CAROL_HANDLE).await;
    }
    let sent = bridge.endpoint.space_info(j.s.space).await.unwrap();
    until(&carol.endpoint, || async {
        let read = carol.endpoint.space_info(j.s.space).await.unwrap().cursor;
        (read >= sent.cursor).then_some(())
    })
    .await;
    let pairs = j.invited_pairs().await;
    assert_eq!(pairs.len(), 6);
    let (last, pair) = pairs.last_key_value().unwrap();
    also(carol, no_contact_in(*pair)).await;
    assert_eq!(j.counterpart(carol).await, Default::default());
    assert_eq!(j.counterpart(carol).await.declined, [*last]);
    // The next pass goes on with the others, and one of them gets the place that is free.
    let refused = carol.endpoint.airlock().await.unwrap()[0].space;
    carol.endpoint.decline_from_airlock(refused).await.unwrap();
    assert_eq!(j.counterpart(carol).await.held.len(), 1);
}

/// Nor can the bridge by inviting them into groups of its own. Others still reach them then, and a
/// colleague has no such limit.
#[test]
fn a_bridge_does_not_fill_a_persons_airlock_with_groups() {
    world::on_large_stack(groups_world);
}
async fn groups_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let (bridge, alice, carol) = (&j.s.member, &j.s.alice, &j.s.carol);
    let pki = &j.s.world.pki;
    world::is_asked(carol, pki).await;
    let held = async |host, count| world::group_invitations_held(host, carol, pki, count).await;
    assert_eq!(held(bridge, 18).await, 16);
    assert_eq!(held(alice, 18).await, 18);
}

/// The bridge offers a conversation through itself, and nothing else in its place.
#[test]
fn a_group_is_not_taken_for_a_conversation_through_the_bridge() {
    world::on_large_stack(not_a_pair_world);
}
async fn not_a_pair_world() {
    let _serial = SERIAL.lock().await;
    let j = Journey::new().await;
    let (bridge, carol, pki) = (&j.s.member.endpoint, &j.s.carol, &j.s.world.pki);
    world::is_asked(carol, pki).await;
    let team = pki.template(rtk_policy::SpaceTemplate::Team);
    let group = bridge.create_space(team, rtk_sdk::SpaceKind::Group);
    let group = group.await.unwrap();
    let invitation = bridge.invite_before_publishing(group, carol.principal);
    let offered = Dialogue::PairInvitation {
        registration: rtk_types::RegistrationId::from_bytes([77; 16]),
        space: group,
        invitation: invitation.await.unwrap(),
    };
    let sent = rtk_bridges::dialogue::send(bridge, &j.s.m, j.s.space, &offered).await;
    sent.unwrap();
    let said = bridge.space_info(j.s.space).await.unwrap().cursor;
    until(&carol.endpoint, || async {
        let read = carol.endpoint.space_info(j.s.space).await.unwrap().cursor;
        (read >= said).then_some(())
    })
    .await;
    assert_eq!(j.counterpart(carol).await, Default::default());
    assert!(carol.endpoint.airlock().await.unwrap().is_empty());
}

/// One account cannot go on asking, and what it is told then says nothing of whom it asks for.
#[test]
fn a_platform_user_asks_for_people_only_so_often() {
    world::on_large_stack(so_often_world);
}
async fn so_often_world() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let terms = Terms {
        hours: 3 * 24,
        ..Default::default()
    };
    let mut s = Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, terms).await;
    let decisions = Arc::new(rtk_env::MemorySink::new());
    assert!(s.member.endpoint.trace_decisions(decisions.clone()));
    s.base.restart_bridge();
    let j = Journey::on(s).await;
    for blanks in 0..20 {
        let text = format!("nobody@test.example{}", " ".repeat(blanks));
        j.talks("U-dan", &text).await;
        assert_eq!(j.told("U-dan").last().unwrap(), UNREACHABLE);
    }
    for handle in [CAROL_HANDLE, "somebody@test.example"] {
        j.talks("U-dan", handle).await;
        assert_eq!(j.told("U-dan").last().unwrap(), ASKED_TOO_OFTEN);
    }
    assert!(j.read_by_the_bridge().await.is_empty(), "nobody was asked");
    // It is that user's own limit, and it ends.
    j.talks("U-eve", "nobody@test.example").await;
    assert_eq!(j.told("U-eve"), [UNREACHABLE]);
    j.s.pass_time(&clock, DurationMs::from_hours(25)).await;
    j.talks("U-dan", &format!("{CAROL_HANDLE} ")).await;
    assert_eq!(j.told("U-dan").last().unwrap(), NOT_KNOWN_YET);
    let mut starts = 0;
    for record in decisions.take() {
        if record.machine == rtk_bridges::trace::START {
            assert!(record.digest_matches());
            assert_eq!(
                record.decision,
                rtk_bridges::trace::replay(&record, Default::default()).unwrap()
            );
            starts += 1;
        }
    }
    assert!(starts >= 23);
}

#[test]
fn retry_after_welcome_acceptance_does_not_send_it_twice() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let j = Journey::new().await;
        j.talks("U-dan", BOB_HANDLE).await;
        let pair = until(&j.s.bob.endpoint, || async {
            j.counterpart(&j.s.bob).await.offered.pop()
        })
        .await;
        j.read_by_the_bridge().await;
        let point = "bridge.pair.welcomed";
        rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        let round = j.service.round().await;
        rtk_env::failpoints::remove(point);
        let report = round.attachments[0].dialogue.as_ref().unwrap();
        assert_eq!(report.waiting, [Outcome::JournalUnavailable]);
        let j = j.restart();
        let round = j.service.round().await;
        let report = round.attachments[0].dialogue.as_ref().unwrap();
        assert!(
            report.waiting.is_empty() && report.refused.is_empty(),
            "{report:?}"
        );
        j.s.m.read_through(j.s.space, sdk::WAIT).await.unwrap();
        let messages = j.read_by_the_bridge().await;
        assert_eq!(messages.iter().filter(|msg| matches!(msg, Dialogue::PairWelcome { registration, .. } if *registration == pair)).count(), 1);
        j.joined(&j.s.bob).await;
    });
}

#[test]
fn linking_after_join_offers_a_fresh_invitation_without_unlocking_the_old_pair() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let j = Journey::new().await;
        j.talks("U-bob", CAROL_HANDLE).await;
        let pair = j.joined(&j.s.carol).await;
        let endpoint = &j.s.carol.endpoint;
        let before = endpoint.space_info(pair).await.unwrap();
        assert!(matches!(
            before.kind,
            rtk_sdk::SpaceKind::BridgedPair {
                linked_principal: None,
                ..
            }
        ));
        let template = || j.s.world.pki.template(rtk_policy::SpaceTemplate::Direct);
        assert!(
            endpoint
                .open_direct_from_bridged(pair, template())
                .await
                .is_err()
        );
        world::link_bob(&j.s).await;
        let direct = until(endpoint, || async {
            j.service.round().await;
            endpoint
                .open_direct_from_bridged(pair, template())
                .await
                .ok()
        })
        .await;
        let rtk_sdk::DirectSpace::Proposed { space, invitation } = direct else {
            panic!("fresh direct invitation")
        };
        assert_ne!(space, pair);
        assert_eq!(invitation.statement.invitee, j.s.bob.principal);
        assert!(endpoint.space_info(space).await.is_err());
        let after = endpoint.space_info(pair).await.unwrap();
        assert_eq!(after.kind, before.kind);
        assert_eq!(after.members, before.members);
        assert_eq!(after.epoch, before.epoch);
    });
}
