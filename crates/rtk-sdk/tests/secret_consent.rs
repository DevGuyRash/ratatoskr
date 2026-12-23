//! What a sealer learns of a recipient before it seals a secret (PRD §7.11, §12.9 "Secrets sent to
//! me", §7.6): the custodian the recipient's key-transparency entry publishes, and the
//! recipient's own answer to exactly the secret offered.
mod common;
use common::{Member, WAIT, eventually, introduce, system_pki};
use rtk_kt::{KtAttribute, KtEntry};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, Endpoint, JoinDecision, OfferedSecret, SecretConsent, SpaceKind};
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

fn secret(id: u8, generation: u64, class: MraClass) -> OfferedSecret {
    OfferedSecret {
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

    // A device whose driver stated nothing answers the weakest class, to which nothing is sealed.
    let first = ask(&creators, space, &agent, secret(1, 1, MraClass::Mra1), WAIT)
        .await
        .unwrap();
    assert_eq!(
        (first.refusal, first.enforcement),
        (None, EnforcementClass::X0)
    );
    agent
        .endpoint
        .state_secret_enforcement(EnforcementClass::X2)
        .await
        .unwrap();
    let offered = secret(2, 1, MraClass::Mra1);
    let given = ask(&creators, space, &agent, offered.clone(), WAIT)
        .await
        .unwrap();
    assert_eq!(
        (given.refusal.clone(), given.enforcement),
        (None, EnforcementClass::X2)
    );

    // The recipient answers nothing from here on.
    agents.close().await;
    assert_eq!(
        ask(&creators, space, &agent, offered.clone(), SILENCE).await,
        Ok(given),
        "the same offer keeps its answer"
    );
    for (wider, what) in [
        (secret(3, 1, MraClass::Mra1), "another secret"),
        (secret(2, 2, MraClass::Mra1), "another generation"),
        (
            secret(2, 1, MraClass::Mra4),
            "a wider use of the same secret",
        ),
    ] {
        assert_eq!(
            ask(&creators, space, &agent, wider, SILENCE).await,
            Err(Outcome::PolicyInputStale),
            "{what}"
        );
    }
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
            Some((SecretHandleId::from_bytes([1; 16]), Generation(2))),
        )
        .await
        .unwrap();
    assert_eq!(
        answer(secret(1, 2, MraClass::Mra1)).await,
        Some(Outcome::PolicyDenied),
        "a second share of what it holds"
    );
    assert_eq!(
        answer(secret(1, 3, MraClass::Mra1)).await,
        None,
        "its next generation"
    );
    common::refuse_secrets(&pki, &agent).await;
    assert_eq!(
        answer(secret(4, 1, MraClass::Mra1)).await,
        Some(Outcome::DeclinedByRecipientPolicy)
    );
    creators.close().await;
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
    clock.advance(defaults::KT_MAX_STALENESS.saturating_add(DurationMs::from_mins(1)));
    assert_eq!(
        recipient(agent.principal).await,
        Err(Outcome::PolicyInputStale),
        "the proof is no longer fresh"
    );
    creators.close().await;
    agents.close().await;
}
