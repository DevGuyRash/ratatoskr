#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! How a bridge spreads what it asks the logs about the members of its spaces (PRD §17.6 "Start
//! talking"): somebody given a name is found soon in every one of them, and the brokers' limits are
//! left to those who cannot wait.
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
use platform::HttpsFake;
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, KtSource, SpaceKind};
use rtk_testkit::TestCa;
use rtk_types::{DurationMs, PrincipalId, SpaceId};
use sdk::{Member, Pki, WAIT};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
};

const MINUTE: DurationMs = DurationMs::from_mins(1);

/// Whom `log` was asked for since it was last asked this, and how often.
fn asked(log: &HttpsFake) -> BTreeMap<PrincipalId, usize> {
    let mut asked = BTreeMap::new();
    for seen in std::mem::take(&mut *log.seen.lock().unwrap()) {
        if seen.path == rtk_sdk::KT_LOOKUP_PATH {
            let Ok(rtk_kt::LookupIdentifier::Principal(who)) = rtk_codec::from_slice(&seen.body)
            else {
                panic!("only members are looked up");
            };
            *asked.entry(who).or_default() += 1;
        }
    }
    asked
}
fn source(log: &HttpsFake, ca: &TestCa, pki: &Pki) -> KtSource {
    KtSource {
        network: sdk::loopback_network(ca, pki.clock.clone(), &[log.port]),
        broker: log.origin(),
    }
}
/// `bridge` takes `newcomer` into `space`. They need not hear of it.
async fn admits(bridge: &Member, client: &BrokerClient, newcomer: &Member, space: SpaceId) {
    sdk::introduce(bridge, newcomer).await;
    let endpoint = &bridge.endpoint;
    let invitation = endpoint.invite(space, newcomer.principal).await.unwrap();
    let decision = newcomer.endpoint.consider_invitation(invitation).await;
    let offer = match decision.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => sdk::accept_from_airlock(newcomer, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
    };
    let pending = endpoint.admit(offer).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
}
/// The bridge learns how far the log has grown, as its daemon does every minute, and reads what is
/// due as often as its daemon does within that minute.
async fn a_minute(bridge: &Member, log: &KtSource, spaces: &[SpaceId]) {
    let endpoint = &bridge.endpoint;
    let own = endpoint.refresh_principal_kt(log, bridge.principal).await;
    own.unwrap();
    for _ in 0..6 {
        endpoint.keep_member_lookups(log, spaces).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn members_of_all_spaces_take_turns_while_the_log_keeps_growing() {
    let clock = ManualClock::new(SystemClock.now());
    let pki = Arc::new(Pki::new(Arc::new(clock.clone())));
    let broker = pki.sqlite_broker();
    let bridge = Member::enroll(&pki, 7100, PrincipalKind::Service).await;
    let client = BrokerClient::start(bridge.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    let mut members = Vec::new();
    let mut seed = 7101;
    for size in [8, 8, 8, 1] {
        let template = pki.template(rtk_policy::SpaceTemplate::Team);
        let made = bridge.endpoint.create_space(template, SpaceKind::Group);
        let space = made.await.unwrap();
        for _ in 0..size {
            let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
            seed += 1;
            admits(&bridge, &client, &member, space).await;
            members.push(member.principal);
        }
        spaces.push(space);
    }
    let own = bridge.endpoint.identity().await.unwrap();
    let own = own.certificate.statement;
    let grows = {
        let (pki, own) = (pki.clone(), own.clone());
        move || {
            let active = rtk_kt::HandleStatus::Active;
            pki.kt_named(own.clone(), "bridge@test.example", active);
        }
    };
    let ca = TestCa::new();
    // Whether the log grows between the two reads that make a lookup.
    let restless = Arc::new(AtomicBool::new(false));
    let log = {
        let (answers, restless, grows) = (pki.kt_answers(), restless.clone(), grows.clone());
        let answer = move |seen: &platform::Seen, _| {
            if seen.path == rtk_sdk::KT_CHECKPOINT_PATH && restless.load(SeqCst) {
                grows();
            }
            answers(&seen.path, &seen.body)
        };
        HttpsFake::with(&ca, Arc::new(answer)).await
    };
    let source = source(&log, &ca, &pki);

    let mut turns: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for minute in 0..5 {
        grows();
        a_minute(&bridge, &source, &spaces).await;
        let mut asked = asked(&log);
        asked.remove(&bridge.principal);
        assert_eq!(asked.values().sum::<usize>(), 20, "minute {minute}");
        for who in asked.into_keys() {
            turns.entry(who).or_default().push(minute);
        }
        clock.advance(MINUTE);
    }
    for member in &members {
        let turns = &turns[member];
        assert!(turns[0] <= 1, "{turns:?}");
        for pair in turns.windows(2) {
            assert!(pair[1] - pair[0] <= 2, "{turns:?}");
        }
        assert!(turns.last().unwrap() + 2 >= 5, "{turns:?}");
    }
    // Every question counts, also where the answer is of no use.
    grows();
    let own = bridge
        .endpoint
        .refresh_principal_kt(&source, bridge.principal);
    own.await.unwrap();
    asked(&log);
    restless.store(true, SeqCst);
    for _ in 0..6 {
        let kept = bridge.endpoint.keep_member_lookups(&source, &spaces);
        kept.await.unwrap();
    }
    assert_eq!(asked(&log).values().sum::<usize>(), 20);
}

/// The broker of another org that refuses holds up nobody whom the own one answers for.
#[tokio::test(flavor = "multi_thread")]
async fn a_broker_that_refuses_is_the_only_one_left_alone() {
    let clock = ManualClock::new(SystemClock.now());
    let home = Pki::new(Arc::new(clock.clone()));
    let partner = home.separate_org(9);
    let ca = TestCa::new();
    let answers = home.kt_answers();
    let own_log = HttpsFake::with(
        &ca,
        Arc::new(move |seen, _| answers(&seen.path, &seen.body)),
    )
    .await;
    let refusal = rtk_net::fetch::KT_ADDRESS_LIMIT;
    let refuses = HttpsFake::with(&ca, Arc::new(move |_, _| (429, refusal.to_vec()))).await;

    let broker = home.sqlite_broker();
    let bridge = Member::enroll(&home, 7200, PrincipalKind::Service).await;
    let client = BrokerClient::start(bridge.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let carol = Member::enroll(&home, 7201, PrincipalKind::Human).await;
    let bob = Member::enroll(&partner, 7202, PrincipalKind::Human).await;
    let port = |port: u16| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let file = |org: &Pki, at: u16| org.connection(port(at), ca.cert_der().to_vec());
    let listed = home.partners(vec![file(&partner, refuses.port)]);
    bridge.endpoint.trust_partners(Some(listed)).await.unwrap();
    let listed = partner.partners(vec![file(&home, own_log.port)]);
    bob.endpoint.trust_partners(Some(listed)).await.unwrap();
    let template = home.template(rtk_policy::SpaceTemplate::Team);
    let made = bridge.endpoint.create_space(template, SpaceKind::Group);
    let space = made.await.unwrap();
    admits(&bridge, &client, &bob, space).await;
    admits(&bridge, &client, &carol, space).await;

    let source = source(&own_log, &ca, &home);
    // What the partner's log said of him grows too old, and it is asked again every minute.
    clock.advance(DurationMs::from_mins(31));
    a_minute(&bridge, &source, &[space]).await;
    asked(&own_log);
    asked(&refuses);
    let identity = carol.endpoint.identity().await.unwrap();
    for _ in 0..3 {
        clock.advance(MINUTE);
        let named = identity.certificate.statement.clone();
        home.kt_named(named, "carol@test.example", rtk_kt::HandleStatus::Active);
        a_minute(&bridge, &source, &[space]).await;
        assert_eq!(asked(&refuses).get(&bob.principal), Some(&1));
        assert_eq!(asked(&own_log).get(&carol.principal), Some(&1));
    }
}

/// A member whose devices cannot be checked any more, because the org that certified them changed its
/// root, says nothing of the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_that_cannot_be_checked_holds_up_no_other() {
    let clock = ManualClock::new(SystemClock.now());
    let home = Pki::new(Arc::new(clock.clone()));
    let (partner, renewed) = (home.separate_org(9), home.separate_org(11));
    let ca = TestCa::new();
    let serve = async |org: &Pki| {
        let answers = org.kt_answers();
        let answer = move |seen: &platform::Seen, _| answers(&seen.path, &seen.body);
        HttpsFake::with(&ca, Arc::new(answer)).await
    };
    let (own_log, partners_log) = (serve(&home).await, serve(&partner).await);

    let broker = home.sqlite_broker();
    let bridge = Member::enroll(&home, 7300, PrincipalKind::Service).await;
    let client = BrokerClient::start(bridge.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let carol = Member::enroll(&home, 7301, PrincipalKind::Human).await;
    let dan = Member::enroll(&home, 7302, PrincipalKind::Human).await;
    let agent = Member::enroll_org_managed(&partner, 7303).await;
    let takes_part = rtk_policy::AgentConsentPolicy {
        own_org: Some(home.org),
        ..Default::default()
    };
    let agents = &agent.endpoint;
    agents
        .configure_consent(None, Some(takes_part))
        .await
        .unwrap();
    let file = |org: &Pki, log: &HttpsFake| {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], log.port));
        org.connection(at, ca.cert_der().to_vec())
    };
    let trusts = async |list| bridge.endpoint.trust_partners(Some(list)).await.unwrap();
    trusts(home.partners(vec![file(&partner, &partners_log)])).await;
    let listed = partner.partners(vec![file(&home, &own_log)]);
    agent.endpoint.trust_partners(Some(listed)).await.unwrap();
    let mut spaces = Vec::new();
    for members in [[&agent, &carol], [&carol, &dan]] {
        let template = home.template(rtk_policy::SpaceTemplate::Team);
        let made = bridge.endpoint.create_space(template, SpaceKind::Group);
        let space = made.await.unwrap();
        for member in members {
            admits(&bridge, &client, member, space).await;
        }
        spaces.push(space);
    }

    // Only Dan's lookup is old. The partner keeps its log and changes its root and authority.
    clock.advance(DurationMs::from_mins(31));
    let source = source(&own_log, &ca, &home);
    for member in [&agent, &carol] {
        let read = bridge
            .endpoint
            .refresh_principal_kt(&source, member.principal);
        read.await.unwrap();
    }
    let mut changed = file(&partner, &partners_log);
    let authority = rtk_identity::IdentityAuthorityKeyCertificate::sign(
        partner.org,
        renewed.authority.verifying_key(),
        home.now(),
        home.now().saturating_add(DurationMs::from_days(30)),
        &renewed.root,
    );
    changed.broker.anchor.root = renewed.root.verifying_key();
    changed.broker.anchor.authorities = vec![authority.unwrap()];
    changed.broker.anchor.signers = Some(renewed.signers());
    trusts(home.partners(vec![changed])).await;
    let identity = carol.endpoint.identity().await.unwrap();
    home.kt_named(
        identity.certificate.statement,
        "new@test.example",
        rtk_kt::HandleStatus::Active,
    );

    asked(&own_log);
    a_minute(&bridge, &source, &spaces).await;
    let mut asked = asked(&own_log);
    asked.remove(&bridge.principal);
    assert_eq!(
        asked,
        BTreeMap::from([(carol.principal, 1), (dan.principal, 1)])
    );
    let named = async |space, name: &str| {
        let named = bridge.endpoint.members_named(space, name.to_owned()).await;
        let named = named.unwrap();
        (named.holders, named.complete)
    };
    let new = "new@test.example";
    assert_eq!(named(spaces[1], new).await, (vec![carol.principal], true));
    assert_eq!(named(spaces[0], new).await, (vec![carol.principal], false));
}
