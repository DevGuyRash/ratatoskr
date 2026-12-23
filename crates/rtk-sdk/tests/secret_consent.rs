//! What a sealer learns of a recipient before it seals a secret (PRD §7.11, §12.9 "Secrets sent to
//! me", §7.6): the custodian the recipient's key-transparency entry publishes, and the
//! recipient's own answer to exactly the secret offered.
mod common;
use common::{Member, WAIT, eventually, introduce, system_pki};
use rtk_kt::{KtAttribute, KtEntry};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{
    BrokerClient, Endpoint, JoinDecision, OfferedSecret, SecretConsent, SecretStanding, SpaceKind,
};
use rtk_types::{
    CustodianClass, DurationMs, EnforcementClass, Generation, HasOutcome, MraClass, Outcome,
    PrincipalId, SecretHandleId, SpaceId, UseClass, defaults,
};
use std::time::Duration;

/// How long a test waits for an answer that must not come.
const SILENCE: Duration = Duration::from_secs(2);

async fn space_with(
    pki: &common::Pki,
    owner: &Member,
    client: &BrokerClient,
    members: &[&Member],
) -> SpaceId {
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    for member in members {
        let invitation = owner
            .endpoint
            .invite(space, member.principal)
            .await
            .unwrap();
        let JoinDecision::Offer(offer) = member
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap()
        else {
            panic!("group admission allowed")
        };
        let pending = owner.endpoint.admit(*offer).await.unwrap();
        client.wait_accepted(pending.commit, WAIT).await.unwrap();
        let welcome = owner.endpoint.welcome(pending).await.unwrap();
        member.endpoint.accept_welcome(welcome).await.unwrap();
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.is_ok()
        })
        .await;
    }
    space
}

fn secret(creator: &Member, id: u8, generation: u64, class: MraClass) -> OfferedSecret {
    OfferedSecret {
        creator: creator.principal,
        relay: None,
        handle: SecretHandleId::from_bytes([id; 16]),
        generation: Generation(generation),
        uses: vec![("deploy".into(), UseClass::Mediated(class))],
    }
}

/// `asker` offers `secret` to `to` and waits for its answer.
async fn ask(
    asker: &BrokerClient,
    space: SpaceId,
    to: &Member,
    secret: OfferedSecret,
    wait: Duration,
) -> Result<SecretConsent, Outcome> {
    asker
        .secret_consents(space, vec![(to.principal, to.device)], secret, wait)
        .await
        .map(|mut answers| answers.remove(0))
        .map_err(|error| error.outcome())
}

/// An answer stands for the asker, the secret, its generation, its uses and the space it was
/// given for, and for nothing broader: anything else needs the recipient again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_stands_only_for_the_offer_it_was_given_to() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7201, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7202, PrincipalKind::Agent).await;
    let other = Member::enroll(&pki, 7203, PrincipalKind::Human).await;
    for (a, b) in [(&creator, &agent), (&creator, &other), (&agent, &other)] {
        introduce(a, b).await;
    }
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    let others = BrokerClient::start(other.endpoint.clone(), broker.connector());
    for client in [&creators, &agents, &others] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &creator, &creators, &[&agent, &other]).await;
    let elsewhere = space_with(&pki, &creator, &creators, &[&agent]).await;

    let offered = secret(&creator, 2, 1, MraClass::Mra1);
    let given = ask(&creators, space, &agent, offered.clone(), WAIT)
        .await
        .unwrap();
    assert_eq!(given.refusal, None);

    // The recipient answers nothing from here on.
    agents.close().await;
    assert_eq!(
        ask(&creators, space, &agent, offered.clone(), SILENCE).await,
        Ok(given),
        "the same offer keeps its answer"
    );
    for (wider, what) in [
        (secret(&creator, 3, 1, MraClass::Mra1), "another secret"),
        (secret(&creator, 2, 2, MraClass::Mra1), "another generation"),
        (
            secret(&creator, 2, 1, MraClass::Mra4),
            "a wider use of the same secret",
        ),
    ] {
        assert_eq!(
            ask(&creators, space, &agent, wider, SILENCE).await,
            Err(Outcome::PolicyInputStale),
            "{what}"
        );
    }
    let mut relayed = offered.clone();
    relayed.relay = Some(rtk_types::RequestId::from_bytes([1; 16]));
    assert_eq!(
        ask(&creators, space, &agent, relayed, SILENCE).await,
        Err(Outcome::PolicyInputStale),
        "a relay of it"
    );
    assert_eq!(
        ask(&creators, elsewhere, &agent, offered.clone(), SILENCE).await,
        Err(Outcome::PolicyInputStale),
        "another space"
    );
    assert_eq!(
        ask(&others, space, &agent, offered, SILENCE).await,
        Err(Outcome::PolicyInputStale),
        "another asker"
    );
    creators.close().await;
    others.close().await;
}

/// The recipient's manifest decides, and what its custodian already holds is not taken twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recipient_refuses_by_its_own_rule_and_takes_one_share() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7211, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7212, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    for client in [&creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &creator, &creators, &[&agent]).await;
    let answer = async |secret| {
        ask(&creators, space, &agent, secret, WAIT)
            .await
            .unwrap()
            .refusal
    };
    let message = rtk_types::MessageRef {
        space,
        seq: rtk_types::Seq(1),
        header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
    };
    agent
        .endpoint
        .secret_handed_over(
            message,
            Some((
                SecretHandleId::from_bytes([1; 16]),
                Generation(2),
                creator.principal,
            )),
        )
        .await
        .unwrap();
    assert_eq!(
        answer(secret(&creator, 1, 2, MraClass::Mra1)).await,
        Some(Outcome::PolicyDenied),
        "a second share of what it holds"
    );
    assert_eq!(
        answer(secret(&creator, 1, 3, MraClass::Mra1)).await,
        None,
        "its next generation"
    );
    common::refuse_secrets(&pki, &agent).await;
    assert_eq!(
        answer(secret(&creator, 4, 1, MraClass::Mra1)).await,
        Some(Outcome::DeclinedByRecipientPolicy)
    );
    creators.close().await;
    agents.close().await;
}

/// A yes is for one share: until it lapses, the recipient takes no other share of that secret,
/// whoever offers it, so two relays within its hour cannot both move uses to one custodian.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recipient_says_yes_to_one_relay_of_a_secret_at_a_time() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7231, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7232, PrincipalKind::Agent).await;
    let other = Member::enroll(&pki, 7233, PrincipalKind::Human).await;
    for (a, b) in [(&creator, &agent), (&creator, &other), (&agent, &other)] {
        introduce(a, b).await;
    }
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    let others = BrokerClient::start(other.endpoint.clone(), broker.connector());
    for client in [&creators, &agents, &others] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &creator, &creators, &[&agent, &other]).await;
    let relay = |request: u8| OfferedSecret {
        relay: Some(rtk_types::RequestId::from_bytes([request; 16])),
        ..secret(&creator, 5, 1, MraClass::Mra1)
    };
    let refusal = async |asker: &BrokerClient, offer| {
        ask(asker, space, &agent, offer, WAIT)
            .await
            .unwrap()
            .refusal
    };
    assert_eq!(refusal(&creators, relay(1)).await, None);
    assert_eq!(
        refusal(&creators, relay(1)).await,
        None,
        "the same relay, asked again"
    );
    for asker in [&creators, &others] {
        assert_eq!(
            refusal(asker, relay(2)).await,
            Some(Outcome::PolicyDenied),
            "another share while the first may be on its way"
        );
    }
    clock.advance(defaults::CONSENT_FRESHNESS.saturating_add(DurationMs::from_mins(1)));
    for member in [&creator, &agent, &other] {
        member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    }
    assert_eq!(
        refusal(&creators, relay(3)).await,
        None,
        "the first yes lapsed unused"
    );
    for client in [creators, agents, others] {
        client.close().await;
    }
}

/// A handle is its creator's: every member reads whose it is in the first offer, so nobody else
/// offers their own secret under it, nor holds up the creator with an offer of a relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_takes_or_blocks_another_creators_handle() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7251, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7252, PrincipalKind::Agent).await;
    let first = Member::enroll(&pki, 7253, PrincipalKind::Agent).await;
    let rival = Member::enroll(&pki, 7254, PrincipalKind::Human).await;
    let members = [&creator, &agent, &first, &rival];
    for (index, a) in members.iter().enumerate() {
        for b in &members[index + 1..] {
            introduce(a, b).await;
        }
    }
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    let firsts = BrokerClient::start(first.endpoint.clone(), broker.connector());
    let rivals = BrokerClient::start(rival.endpoint.clone(), broker.connector());
    for client in [&creators, &agents, &firsts, &rivals] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &creator, &creators, &[&agent, &first, &rival]).await;
    let refusal = async |asker: &BrokerClient, to: &Member, offer| {
        ask(asker, space, to, offer, WAIT).await.unwrap().refusal
    };
    // The creator offers its secret to somebody else; the agent reads that offer too.
    let offered = secret(&creator, 8, 1, MraClass::Mra1);
    assert_eq!(refusal(&creators, &first, offered.clone()).await, None);
    let stolen = OfferedSecret {
        generation: Generation(9),
        ..secret(&rival, 8, 1, MraClass::Mra1)
    };
    assert_eq!(
        refusal(&rivals, &agent, stolen).await,
        Some(Outcome::PolicyDenied),
        "the rival's own secret under the creator's handle"
    );
    assert_eq!(
        refusal(&rivals, &agent, offered.clone()).await,
        Some(Outcome::PolicyDenied),
        "the creator's secret, offered by somebody else as if it were its creator"
    );
    let relayed = OfferedSecret {
        generation: Generation(9),
        relay: Some(rtk_types::RequestId::from_bytes([9; 16])),
        ..offered.clone()
    };
    assert_eq!(refusal(&rivals, &agent, relayed).await, None);
    assert_eq!(
        refusal(&creators, &agent, offered).await,
        None,
        "a relay nobody can vouch for does not hold up the creator"
    );
    for client in [creators, agents, firsts, rivals] {
        client.close().await;
    }
}

/// A secret stands only while its creator, who alone can revoke it, is in its space: once they are
/// out it is over for everybody, and whoever removes them can say how many that ends. For
/// somebody who is not in the space, it never stood (§7.11 "Revoke").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_ends_with_its_creators_membership() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 7261, PrincipalKind::Human).await;
    let creator = Member::enroll(&pki, 7262, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7263, PrincipalKind::Agent).await;
    let outsider = Member::enroll(&pki, 7264, PrincipalKind::Agent).await;
    for (a, b) in [(&owner, &creator), (&owner, &agent), (&creator, &agent)] {
        introduce(a, b).await;
    }
    let owners = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    for client in [&owners, &creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &owner, &owners, &[&creator, &agent]).await;
    let handle = SecretHandleId::from_bytes([61; 16]);
    let custodian = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(7265));
    let payload = rtk_proto::SecretPayload {
        handle: rtk_types::SecretHandle::new(
            handle,
            "shared".into(),
            rtk_types::SecretKind::Token,
            Vec::new(),
            None,
            pki.now().saturating_add(DurationMs::from_days(1)),
            Vec::new(),
        ),
        envelopes: vec![rtk_proto::SecretEnvelope {
            device: agent.device,
            custodian_key: custodian.public_key(),
            envelope: rtk_crypto::hpke_seal(&custodian.public_key(), b"custody", b"", b"sealed")
                .unwrap(),
        }],
        policy: vec![1],
    };
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let sent = creator
        .endpoint
        .send(rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Secret(payload),
        ))
        .await
        .unwrap();
    creators.wait_accepted(sent, WAIT).await.unwrap();
    let shared = async || {
        owner
            .endpoint
            .shared_secrets(space, creator.principal)
            .await
            .unwrap()
    };
    eventually(&owner.endpoint, || async { shared().await == 1 }).await;
    let standing = async |member: &Member| {
        member
            .endpoint
            .secret_standing(space, handle, creator.principal)
            .await
            .unwrap()
    };
    assert_eq!(standing(&agent).await, SecretStanding::Stands);
    assert_eq!(standing(&outsider).await, SecretStanding::Ended);
    let removal = owner
        .endpoint
        .remove_device(space, creator.device)
        .await
        .unwrap();
    owners.wait_accepted(removal, WAIT).await.unwrap();
    eventually(&agent.endpoint, || async {
        standing(&agent).await == SecretStanding::Ended
    })
    .await;
    assert_eq!(shared().await, 1, "what the departure ended");
    for client in [owners, creators, agents] {
        client.close().await;
    }
}

/// Whoever passes a secret on does not lend it their name: its creator needs the recipient's
/// consent too (§12.9 "whose secrets I accept").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_does_not_hide_whose_secret_it_is() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let relayer = Member::enroll(&pki, 7241, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7242, PrincipalKind::Agent).await;
    introduce(&relayer, &agent).await;
    let relayers = BrokerClient::start(relayer.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    for client in [&relayers, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &relayer, &relayers, &[&agent]).await;
    let offer = |id: u8, creator| OfferedSecret {
        creator,
        relay: Some(rtk_types::RequestId::from_bytes([id; 16])),
        ..secret(&relayer, id, 1, MraClass::Mra1)
    };
    let refusal = async |offer| {
        ask(&relayers, space, &agent, offer, WAIT)
            .await
            .unwrap()
            .refusal
    };
    assert_eq!(refusal(offer(6, relayer.principal)).await, None);
    // Nothing is known of this creator, so no rule of the agent's own organization covers it.
    assert_eq!(
        refusal(offer(7, PrincipalId::from_bytes([77; 16]))).await,
        Some(Outcome::DeclinedByRecipientPolicy)
    );
    relayers.close().await;
    agents.close().await;
}

/// Sealing needs a member with a published custodian, proven at a fresh head; the strongest is
/// chosen, and one whose class carries no conformance digest is none (§25 F2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recipients_custodian_comes_from_its_fresh_key_transparency_entry() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7221, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7222, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    for client in [&creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &creator, &creators, &[&agent]).await;
    let recipient = async |principal| {
        creator
            .endpoint
            .secret_recipient(space, principal, None)
            .await
            .map_err(|error| error.outcome())
    };
    assert_eq!(
        recipient(PrincipalId::from_bytes([9; 16])).await,
        Err(Outcome::NotAdmitted)
    );
    assert_eq!(
        recipient(agent.principal).await,
        Err(Outcome::UnsupportedForRecipient),
        "nothing published"
    );
    let key = rtk_crypto::X25519Public::from_bytes([5; 32]);
    agent
        .endpoint
        .certify_custodian(
            key,
            agent.endpoint.device_key(),
            Vec::new(),
            CustodianClass::Sc2,
            [5; 32],
        )
        .await
        .unwrap();
    let entry = agent.endpoint.kt_entry(None, 1).await.unwrap().unwrap();
    let mut facts = agent.facts.clone();
    let mut publish = async |endpoint: &Endpoint, entry: KtEntry| {
        facts.kt.push(pki.kt_entry(entry));
        endpoint.record_principal(facts.clone()).await.unwrap();
    };
    let mut unproven = entry.clone();
    unproven
        .attributes
        .retain(|attribute| !matches!(attribute, KtAttribute::CustodianConformance { .. }));
    publish(&creator.endpoint, unproven).await;
    assert_eq!(
        recipient(agent.principal).await,
        Err(Outcome::UnsupportedForRecipient),
        "a class without its conformance digest"
    );
    publish(&creator.endpoint, entry).await;
    let found = recipient(agent.principal).await.unwrap();
    assert_eq!(
        (
            found.device,
            found.custodian_key,
            found.statement_key,
            found.class,
            found.agent
        ),
        (
            agent.device,
            key,
            agent.endpoint.device_key(),
            CustodianClass::Sc2,
            true
        )
    );
    assert_eq!(
        found.enforcement,
        EnforcementClass::X0,
        "nothing stronger declared"
    );
    let declared = pki.posture(&agent.endpoint, 2, EnforcementClass::X2).await;
    creator.endpoint.record_posture(declared).await.unwrap();
    assert_eq!(
        recipient(agent.principal).await.unwrap().enforcement,
        EnforcementClass::X2,
        "what the device's declaration says"
    );
    clock.advance(defaults::KT_MAX_STALENESS.saturating_add(DurationMs::from_mins(1)));
    assert_eq!(
        recipient(agent.principal).await,
        Err(Outcome::PolicyInputStale),
        "the proof is no longer fresh"
    );
    creators.close().await;
    agents.close().await;
}
