//! What a sealer learns of a recipient before it seals a secret (PRD §7.11, §12.9 "Secrets sent to
//! me", §7.6): the custodian the recipient's key-transparency entry publishes, and the
//! recipient's own answer to exactly the secret offered.
mod common;
use common::{Member, OffClock, WAIT, eventually, introduce, system_pki};
use rtk_kt::{KtAttribute, KtEntry};
use rtk_policy::SpaceTemplate;
use rtk_proto::{ControlPayload, Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Endpoint, JoinDecision, OfferedSecret, SecretConsent, SpaceKind};
use rtk_types::{
    CustodianClass, DurationMs, EnforcementClass, Generation, HasOutcome, MraClass, Outcome,
    PrincipalId, SpaceId, UseClass, defaults,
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
    space_of(pki.template(SpaceTemplate::Team), owner, client, members).await
}

async fn space_of(
    template: rtk_policy::TemplateDocument,
    owner: &Member,
    client: &BrokerClient,
    members: &[&Member],
) -> SpaceId {
    let space = owner
        .endpoint
        .create_space(template, SpaceKind::Group)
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
        carried_from: None,
        transfer: None,
        authority: None,
        custodians: Default::default(),
        creator: creator.principal,
        nonce: [id; 32],
        handle: rtk_proto::secret_handle_id(creator.principal, &[id; 32]).unwrap(),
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
    let proof = given
        .acceptance
        .as_ref()
        .unwrap()
        .verify(&agent.endpoint.device_key())
        .unwrap();
    assert_eq!(
        (proof.recipient, proof.device, proof.space),
        (agent.principal, agent.device, space)
    );
    assert_eq!(
        (proof.creator, proof.handle, proof.generation),
        (creator.principal, offered.handle, offered.generation)
    );
    assert_eq!(proof.uses, offered.uses);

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

/// The recipient's manifest decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recipient_refuses_by_its_own_rule() {
    recipient_refuses(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_manifest_cannot_authorize_a_fresh_secret_offer() {
    recipient_refuses(true).await;
}

/// An answer held from before counts no more, even if its recipient cannot be asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_manifest_ends_an_acceptance_already_held() {
    let pki = system_pki();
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
    let offered = secret(&creator, 11, 1, MraClass::Mra1);
    let given = ask(&creators, space, &agent, offered.clone(), WAIT).await;
    assert!(given.unwrap().acceptance.is_some());
    agents.close().await;
    creator.withdraw_manifest(&pki).await;
    assert_eq!(
        ask(&creators, space, &agent, offered, SILENCE).await,
        Err(Outcome::CapabilityWithdrawn {
            id: "consent.manifest".parse().unwrap()
        })
    );
    creators.close().await;
}

/// A signed acceptance that still waits in the outbox does not leave after the withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_manifest_stops_a_queued_acceptance() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7231, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7232, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    for client in [&creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &creator, &creators, &[&agent]).await;
    agents.close().await;
    let offered = secret(&creator, 12, 1, MraClass::Mra1);
    assert_eq!(
        ask(&creators, space, &agent, offered.clone(), SILENCE).await,
        Err(Outcome::PolicyInputStale),
        "the offer waits for the agent"
    );
    // Close the asker too: every refused send from here on is the agent's.
    creators.close().await;
    let before = broker.send_attempts();
    broker.overload_for(100, rtk_types::DurationMs::from_secs(5));
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    agents.connected(WAIT).await.unwrap();
    eventually(&agent.endpoint, || async {
        broker.send_attempts() > before
    })
    .await;
    agent.withdraw_manifest(&pki).await;
    broker.overload_sends(0, false);
    // The statement of the withdrawal follows the answer in the agent's outbox.
    let accepted = broker.accepted();
    eventually(&agent.endpoint, || async { broker.accepted() > accepted }).await;
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    creators.connected(WAIT).await.unwrap();
    assert_eq!(
        ask(&creators, space, &agent, offered, SILENCE).await,
        Err(Outcome::PolicyInputStale),
        "no acceptance arrived"
    );
    creators.close().await;
    agents.close().await;
}

async fn recipient_refuses(withdraw: bool) {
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
    assert_eq!(answer(secret(&creator, 1, 3, MraClass::Mra1)).await, None);
    if withdraw {
        agent.withdraw_manifest(&pki).await;
    } else {
        common::refuse_secrets(&pki, &agent).await;
    }
    assert_eq!(
        answer(secret(&creator, 4, 1, MraClass::Mra1)).await,
        Some(Outcome::DeclinedByRecipientPolicy)
    );
    creators.close().await;
    agents.close().await;
}

/// A handle holds its creator: nobody else can offer a secret of their own under it, offer the
/// creator's as if it were theirs to give, or keep the creator from offering it.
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
        creator: rival.principal,
        ..offered.clone()
    };
    assert_eq!(
        ask(&rivals, space, &agent, stolen, WAIT).await,
        Err(Outcome::Malformed),
        "the rival's own secret under the creator's handle"
    );
    assert_eq!(
        refusal(&rivals, &agent, offered.clone()).await,
        Some(Outcome::PolicyDenied),
        "the creator's secret, offered by somebody else"
    );
    assert_eq!(refusal(&creators, &agent, offered).await, None);
    for client in [creators, agents, firsts, rivals] {
        client.close().await;
    }
}

/// What the asker puts on the wire, and what comes back.
#[derive(serde::Serialize)]
struct Offer {
    to: std::collections::BTreeSet<PrincipalId>,
    secret: OfferedSecret,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Answer {
    sender: PrincipalId,
    secret: [u8; 32],
    refusal: Option<Outcome>,
    acceptance: Option<Signed<rtk_proto::SecretAcceptance>>,
}

/// A recipient signs for a gift from a space it is not in only under the alias made of that gift,
/// whatever space the asker names (§7.11 S1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gift_from_outside_is_accepted_only_under_its_alias() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7261, PrincipalKind::Human).await;
    let user = Member::enroll(&pki, 7262, PrincipalKind::Human).await;
    introduce(&creator, &user).await;
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let users = BrokerClient::start(user.endpoint.clone(), broker.connector());
    creators.connected(WAIT).await.unwrap();
    users.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &creator, &creators, &user).await;
    let offered = secret(&creator, 9, 2, MraClass::Mra1);
    let refusal = Answer {
        sender: creator.principal,
        secret: rtk_proto::tagged_digest("ratatoskr.secret.offered", &offered).unwrap(),
        refusal: Some(Outcome::Malformed),
        acceptance: None,
    };
    let control = Payload::Control(ControlPayload::Domain {
        name: "rtk.secret.offer-answer/2".into(),
        body: rtk_codec::to_vec(&refusal).unwrap(),
    });
    let thread = user.endpoint.space_info(space).await.unwrap().main_thread;
    let id = user
        .endpoint
        .send(rtk_sdk::Compose::new(space, thread, control))
        .await
        .unwrap();
    let seq = users.wait_accepted(id, WAIT).await.unwrap();
    eventually(&creator.endpoint, || async {
        creator.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let answer = ask(&creators, space, &user, offered.clone(), WAIT)
        .await
        .unwrap();
    assert_eq!(answer.refusal, Some(Outcome::DeclinedByRecipientPolicy));

    let scope = |generation| rtk_proto::secret_scope(offered.handle, Generation(generation));
    let alias = scope(2).unwrap();
    for (named, refusal) in [
        (space, Some(Outcome::PolicyDenied)),
        (scope(1).unwrap(), Some(Outcome::PolicyDenied)),
        (alias, None),
    ] {
        // This program asks for no other, so the offer is posted as a changed one would.
        let offer = Offer {
            to: [user.principal].into(),
            secret: OfferedSecret {
                carried_from: Some(named),
                ..offered.clone()
            },
        };
        let control = Payload::Control(ControlPayload::Domain {
            name: "rtk.secret.offer/2".into(),
            body: rtk_codec::to_vec(&offer).unwrap(),
        });
        let thread = creator
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread;
        let compose = rtk_sdk::Compose::new(space, thread, control);
        let sent = creator.endpoint.send(compose).await.unwrap();
        let asked = creators.wait_accepted(sent, WAIT).await.unwrap();
        let answer = async || {
            for row in creator.endpoint.history(space).await.unwrap() {
                if row.message.seq > asked
                    && let Ok(body) = creator.endpoint.body(row.message).await
                    && let Payload::Control(ControlPayload::Domain { name, body }) = body.payload
                    && name == "rtk.secret.offer-answer/2"
                {
                    return Some(rtk_codec::from_slice::<Answer>(&body).unwrap());
                }
            }
            None
        };
        eventually(&creator.endpoint, || async { answer().await.is_some() }).await;
        let answer = answer().await.unwrap();
        assert_eq!(answer.sender, creator.principal);
        assert_eq!(answer.refusal, refusal);
        let signed = answer.acceptance.map(|signed| signed.statement.space);
        assert_eq!(signed, refusal.is_none().then_some(alias));
    }
    creators.close().await;
    users.close().await;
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
    publish(&creator.endpoint, entry.clone()).await;
    assert_eq!(
        recipient(agent.principal).await,
        Err(Outcome::PolicyInputStale),
        "so far only the log says so"
    );
    let statement = async |key| {
        creator
            .endpoint
            .custodian_statement_key(agent.principal, key, None)
            .await
            .map_err(|e| e.outcome())
    };
    assert_eq!(statement(key).await, Err(Outcome::PolicyInputStale));
    // The device signs for its custodian in its principal's journal, and tells its spaces.
    let device_key = rtk_crypto::KeyStore::signing_key(&*agent.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let certificate = Signed::sign(entry.custodian_keys[0].clone(), &device_key).unwrap();
    let stated = rtk_identity::DeviceCustodian {
        principal: agent.principal,
        certificate,
        statement_key: agent.endpoint.device_key(),
        earlier: Vec::new(),
        conformance: [5; 32],
        apart: None,
    };
    let event = rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::Custodian(
        Signed::sign(stated, &device_key).unwrap(),
    ))
    .to_authority()
    .unwrap();
    let receipt = rtk_broker::wire::IdentitySequenced {
        principal: agent.principal,
        position: 1,
        event: event.dedup_key().unwrap().0,
        sequenced_at: pki.now(),
    };
    let receipt = Signed::sign(receipt, &pki.broker).unwrap();
    agent
        .endpoint
        .take_identity_notices(vec![rtk_sdk::IdentityNotice { receipt, event }])
        .await
        .unwrap();
    eventually(&creator.endpoint, || async {
        recipient(agent.principal).await.is_ok()
    })
    .await;
    assert_eq!(statement(key).await, Ok(agent.endpoint.device_key()));
    let mut offer = secret(&creator, 11, 1, MraClass::Mra1);
    offer.custodians.insert(agent.device, key);
    let consent = ask(&creators, space, &agent, offer, WAIT)
        .await
        .unwrap()
        .acceptance
        .unwrap();
    assert_eq!(
        consent
            .verify(&agent.endpoint.device_key())
            .unwrap()
            .custodian_key,
        Some(key)
    );
    let mut changed = entry.clone();
    let predecessor = rtk_crypto::X25519Public::from_bytes([7; 32]);
    for attribute in &mut changed.attributes {
        if let KtAttribute::CustodianConformance { earlier, .. } = attribute {
            earlier.push(predecessor);
        }
    }
    publish(&creator.endpoint, changed).await;
    assert_eq!(statement(predecessor).await, Err(Outcome::PolicyInputStale));
    let mut changed = entry.clone();
    for attribute in &mut changed.attributes {
        if let KtAttribute::CustodianConformance { statement_key, .. } = attribute {
            *statement_key = creator.endpoint.device_key();
        }
    }
    publish(&creator.endpoint, changed).await;
    assert_eq!(statement(key).await, Err(Outcome::PolicyInputStale));
    // SEC-7.6-LOG-NAMES-A-KEY: whoever runs the log puts a key of theirs beside the genuine device.
    let theirs = rtk_crypto::X25519Public::from_bytes([6; 32]);
    let mut forged = entry.clone();
    forged.custodian_keys[0].custodian_key = theirs;
    for attribute in &mut forged.attributes {
        if let KtAttribute::CustodianConformance { custodian_key, .. } = attribute {
            *custodian_key = theirs;
        }
    }
    publish(&creator.endpoint, forged).await;
    assert_eq!(
        recipient(agent.principal).await,
        Err(Outcome::PolicyInputStale),
        "nothing is sealed to a key the device did not sign for"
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
    // Where the space takes S2 secrets for confined members only (§6.15), nothing is sealed to a
    // device that says it is not, or not any more.
    let mut strict = rtk_policy::TemplateDocument::builtin(SpaceTemplate::Team);
    strict.policy.min_s2_enforcement = Some(EnforcementClass::X2);
    let strict = strict.sign(&pki.release).unwrap();
    let strict = space_of(strict, &creator, &creators, &[&agent]).await;
    for (generation, enforcement, custodian, expected) in [
        (
            3,
            EnforcementClass::X2,
            CustodianClass::Sc3,
            Err(Outcome::UnsupportedForRecipient),
        ),
        (
            4,
            EnforcementClass::X2,
            CustodianClass::Sc2,
            Ok(agent.device),
        ),
        (
            5,
            EnforcementClass::X1,
            CustodianClass::Sc2,
            Err(Outcome::UnsupportedForRecipient),
        ),
    ] {
        let declared = pki.posture(&agent.endpoint, generation, enforcement).await;
        let mut declared = declared.statement;
        declared.declaration.custodian = custodian;
        let declared = Signed::sign(declared, &pki.root).unwrap();
        creator.endpoint.record_posture(declared).await.unwrap();
        let found = creator
            .endpoint
            .secret_recipient(strict, agent.principal, None)
            .await;
        assert_eq!(
            found
                .map(|found| found.device)
                .map_err(|error| error.outcome()),
            expected,
            "{enforcement:?} {custodian:?}"
        );
        assert!(recipient(agent.principal).await.is_ok(), "elsewhere");
    }
    clock.advance(defaults::KT_MAX_STALENESS.saturating_add(DurationMs::from_mins(1)));
    assert_eq!(
        recipient(agent.principal).await,
        Err(Outcome::PolicyInputStale),
        "the proof is no longer fresh"
    );
    creators.close().await;
    agents.close().await;
}

/// The answer carries the server's date. An asker whose clock is behind takes it all the same (§3.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_counts_at_once_though_the_askers_clock_is_behind() {
    let mut pki = system_pki();
    let broker = pki.sqlite_broker();
    let agent = Member::enroll(&pki, 7291, PrincipalKind::Agent).await;
    let clock = OffClock::default();
    pki.clock = std::sync::Arc::new(clock.clone());
    let creator = Member::enroll(&pki, 7292, PrincipalKind::Human).await;
    introduce(&creator, &agent).await;
    let creators = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let agents = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    creators.connected(WAIT).await.unwrap();
    agents.connected(WAIT).await.unwrap();
    let space = space_with(&pki, &creator, &creators, &[&agent]).await;
    for (id, behind) in [(1, 400), (2, 50_000)] {
        clock.set(-behind);
        let offered = secret(&creator, id, 1, MraClass::Mra1);
        let given = ask(&creators, space, &agent, offered, WAIT).await;
        assert_eq!(given.unwrap().refusal, None, "{behind} ms behind");
    }
    creators.close().await;
    agents.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_secret_use_and_the_operator_containment_list_must_allow_the_offer() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7301, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7302, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let a = common::consent::online(&broker, &creator).await;
    let b = common::consent::online(&broker, &agent).await;
    let space = space_with(&pki, &creator, &a, &[&agent]).await;
    let contained = secret(&creator, 21, 1, MraClass::Mra4);
    let refused = ask(&a, space, &agent, contained, WAIT).await.unwrap();
    assert_eq!(refused.refusal, Some(Outcome::DeclinedByRecipientPolicy));
    assert!(refused.acceptance.is_none());
    let mut next = common::consent::manifest(&agent).await;
    next.base_version = Some(next.version);
    next.version += 1;
    let subject = serde_json::from_value(serde_json::json!({
        "secret": { "principal": creator.principal, "class": "MRA-3", "sealed": true }
    }))
    .unwrap();
    next.rules.push(common::consent::rule(
        subject,
        rtk_proto::ConsentAction::Secrets,
        rtk_proto::ConsentDecision::Deny,
    ));
    next.rules.push(common::consent::rule(
        rtk_proto::ConsentSubject::Secret {
            principal: Some(creator.principal),
            sealed: Some(true),
            relay: Some(true),
            class: None,
            name: Some("deploy".to_owned()),
        },
        rtk_proto::ConsentAction::Secrets,
        rtk_proto::ConsentDecision::Deny,
    ));
    agent.endpoint.narrow_consent(next).await.unwrap();
    let mut relay = secret(&creator, 24, 1, MraClass::Mra1);
    relay.transfer = Some(rtk_types::RequestId::from_bytes([24; 16]));
    let refused = ask(&a, space, &agent, relay, WAIT).await.unwrap();
    assert_eq!(refused.refusal, Some(Outcome::DeclinedByRecipientPolicy));
    assert!(refused.acceptance.is_none());
    let bound = secret(&creator, 22, 1, MraClass::Mra1);
    assert!(
        ask(&a, space, &agent, bound, WAIT)
            .await
            .unwrap()
            .acceptance
            .is_some()
    );
    let mut mixed = secret(&creator, 23, 1, MraClass::Mra1);
    mixed
        .uses
        .push(("publish".into(), UseClass::Mediated(MraClass::Mra3)));
    let refused = ask(&a, space, &agent, mixed, WAIT).await.unwrap();
    assert_eq!(refused.refusal, Some(Outcome::DeclinedByRecipientPolicy));
    assert!(refused.acceptance.is_none());
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_ask_waits_for_the_controller() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7441, PrincipalKind::Human).await;
    let rule = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Secrets,
        rtk_proto::ConsentDecision::Ask,
        None,
        rtk_proto::ConsentScope::Global,
        Some(pki.now().saturating_add(DurationMs::from_days(2))),
        false,
        None,
        None,
    )
    .unwrap();
    let recipient = Member::enroll_with_rule(&pki, 7442, PrincipalKind::Human, rule).await;
    introduce(&creator, &recipient).await;
    let a = BrokerClient::start(creator.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(recipient.endpoint.clone(), broker.connector());
    for client in [&a, &b] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, &creator, &a, &[&recipient]).await;
    let offer = secret(&creator, 8, 1, MraClass::Mra1);
    assert_eq!(
        ask(&a, space, &recipient, offer.clone(), SILENCE).await,
        Err(Outcome::PolicyInputStale)
    );
    let held = recipient.endpoint.airlock().await.unwrap();
    assert_eq!(held.len(), 1);
    let proposal = held[0].proposal;
    let statement = rtk_proto::ControllerStatement {
        principal: recipient.principal,
        body: rtk_proto::ControllerStatementBody::AskAnswer {
            proposal,
            answer: rtk_proto::AskAnswer::Allow,
        },
        signed_at: recipient.endpoint.now(),
    };
    let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
        statement,
        &[&common::controller_key(recipient.principal)],
    )
    .unwrap();
    recipient
        .endpoint
        .apply_controller_statement(signed)
        .await
        .unwrap();
    let accepted = ask(&a, space, &recipient, offer.clone(), WAIT)
        .await
        .unwrap();
    assert_eq!(accepted.acceptance.unwrap().statement.handle, offer.handle);
    assert!(recipient.endpoint.airlock().await.unwrap().is_empty());
    a.close().await;
    b.close().await;
}
