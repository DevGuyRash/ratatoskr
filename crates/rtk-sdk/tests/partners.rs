//! The partner orgs an administrator lists (PRD §18.1): whom an endpoint takes for a person of
//! another org, by which root and which log, and what it does when a partner's log contradicts
//! itself or a partner is taken off the list.
#[path = "common/mod.rs"]
mod common;

use common::{Member, Pki, WAIT, introduce, join, system_pki};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_policy::SpaceTemplate;
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::{DeviceId, HasOutcome, Outcome};

/// A connection file of `org`. Nothing here dials it.
fn file(org: &Pki) -> rtk_sdk::provision::Connection {
    org.connection("127.0.0.1:9443".parse().unwrap(), vec![1; 32])
}

/// A public ticket URL selects an exact installed origin. Two partners
/// using the same address cannot select one another's keys.
#[tokio::test]
async fn guest_ticket_origins_need_one_current_partner() {
    let home = system_pki();
    let (east, west) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let endpoint = &alice.endpoint;
    let origin = file(&east).broker.origin();
    let route = || endpoint.partner_broker_at(origin.clone());
    assert!(route().await.unwrap().is_none());
    let list = home.partners(vec![file(&east)]);
    endpoint.trust_partners(Some(list)).await.unwrap();
    assert_eq!(route().await.unwrap().unwrap(), file(&east).broker);
    assert!(
        endpoint
            .partner_broker_at("https://127.0.0.1:9444".into())
            .await
            .unwrap()
            .is_none()
    );
    let list = home.partners(vec![file(&east), file(&west)]);
    endpoint.trust_partners(Some(list)).await.unwrap();
    assert_eq!(
        route().await.unwrap_err().outcome(),
        Outcome::TargetMismatch
    );
    endpoint.trust_partners(None).await.unwrap();
    assert!(route().await.unwrap().is_none());
}

async fn outcome_of(member: &Member, other: &Member) -> Option<Outcome> {
    let recorded = member.endpoint.record_principal(other.facts.clone()).await;
    recorded.err().map(|error| error.outcome())
}

#[tokio::test]
async fn only_people_of_listed_orgs_are_recorded() {
    let home = system_pki();
    let (partner, stranger) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&partner, 2, PrincipalKind::Human).await;
    let eve = Member::enroll(&stranger, 3, PrincipalKind::Human).await;
    assert_eq!(outcome_of(&alice, &bob).await, Some(Outcome::NotAdmitted));

    let list = home.partners(vec![file(&partner)]);
    alice.endpoint.trust_partners(Some(list)).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, None);
    assert_eq!(outcome_of(&alice, &eve).await, Some(Outcome::NotAdmitted));
    let listed = alice.endpoint.partners().await.unwrap().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].org, listed[0].witnesses), (partner.org, 3));
    // The logs of the two orgs have the same name and key here, and say different things. That is
    // no contradiction of either.
    let carol = Member::enroll(&home, 4, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    let listed = alice.endpoint.partners().await.unwrap().unwrap();
    assert!(!listed[0].contradicted);

    // Taken off the list, its people are strangers again.
    let list = home.partners(vec![file(&stranger)]);
    alice.endpoint.trust_partners(Some(list)).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, Some(Outcome::NotAdmitted));
    assert_eq!(outcome_of(&alice, &eve).await, None);
    alice.endpoint.trust_partners(None).await.unwrap();
    assert_eq!(outcome_of(&alice, &eve).await, Some(Outcome::NotAdmitted));
    assert!(alice.endpoint.partners().await.unwrap().unwrap().is_empty());
}

/// A list counts only with the signature of the endpoint's own org, and as a whole.
#[tokio::test]
async fn a_list_that_is_not_the_own_orgs_counts_for_nothing() {
    let home = system_pki();
    let (partner, stranger) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&partner, 2, PrincipalKind::Human).await;
    let good = || home.partners(vec![file(&partner)]);

    let mut resigned = good();
    resigned.statement.partners = vec![file(&stranger)];
    let forged = Signed::sign(good().statement, &stranger.root).unwrap();
    for (list, expected) in [
        (resigned, Outcome::SignatureInvalid),
        (forged, Outcome::SignatureInvalid),
        (
            stranger.partners(vec![file(&partner)]),
            Outcome::NotAdmitted,
        ),
        (
            home.partners(vec![file(&partner), file(&partner)]),
            Outcome::Malformed,
        ),
        (home.partners(vec![file(&home)]), Outcome::Malformed),
    ] {
        alice.endpoint.trust_partners(Some(good())).await.unwrap();
        let refused = alice.endpoint.trust_partners(Some(list)).await;
        assert_eq!(refused.unwrap_err().outcome(), expected);
        // What was trusted before does not stand in for it, and the endpoint says why.
        assert_eq!(alice.endpoint.partners().await.unwrap(), Err(expected));
        assert_eq!(outcome_of(&alice, &bob).await, Some(Outcome::NotAdmitted));
    }
    alice.endpoint.trust_partners(Some(good())).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, None);
}

/// A partner's log that shows two histories admits nobody any more. The own org's people, and the
/// own log, are not touched by it.
#[tokio::test]
async fn a_partners_forked_log_stops_only_that_partner() {
    let home = system_pki();
    // The same org twice: one operator that keeps two logs under one key.
    let (shown, hidden) = (home.separate_org(9), home.separate_org(9));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&shown, 2, PrincipalKind::Human).await;
    let eve = Member::enroll(&hidden, 3, PrincipalKind::Human).await;
    let list = || home.partners(vec![file(&shown)]);
    alice.endpoint.trust_partners(Some(list())).await.unwrap();
    assert_eq!(outcome_of(&alice, &bob).await, None);
    assert_eq!(outcome_of(&alice, &eve).await, Some(Outcome::PolicyDenied));
    let listed = alice.endpoint.partners().await.unwrap().unwrap();
    assert!(listed[0].contradicted);
    // The evidence outlives a new copy of the list.
    alice.endpoint.trust_partners(Some(list())).await.unwrap();
    assert!(outcome_of(&alice, &bob).await.is_some());

    let carol = Member::enroll(&home, 4, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    alice.endpoint.require_fresh_authority().await.unwrap();
}

/// What `org` would have to say to take over the person `member` is: their public certificates under
/// a credential of its own, later than theirs, in its own log.
async fn claimed_by(org: &Pki, member: &Member) -> rtk_sdk::PrincipalFacts {
    let mut facts = member.facts.clone();
    let mut credential = facts.credential.statement.clone();
    credential.org = org.org;
    credential.handle = None;
    credential.issued_at = org.now();
    facts.credential = Signed::sign(credential, &org.authority).unwrap();
    facts.authority = org.authority_cert.clone();
    let identity = member.endpoint.identity().await.unwrap();
    facts.kt = vec![org.kt(identity.certificate.statement)];
    facts
}

/// §4.1: a principal has one org for good. A first device that certified itself names none, so any
/// authority could vouch for its person.
#[tokio::test]
async fn a_partner_cannot_claim_a_person_of_another_org() {
    let home = system_pki();
    let partner = home.separate_org(9);
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let carol = Member::enroll(&home, 4, PrincipalKind::Human).await;
    let dave = Member::enroll(&home, 5, PrincipalKind::Human).await;
    let forged = claimed_by(&partner, &carol).await;
    let list = || Some(home.partners(vec![file(&partner)]));
    for member in [&alice, &dave] {
        member.endpoint.trust_partners(list()).await.unwrap();
    }
    introduce(&alice, &carol).await;
    let refused = alice.endpoint.record_principal(forged.clone()).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SignatureInvalid);
    // An endpoint does not lose itself either.
    let own = claimed_by(&partner, &alice).await;
    let refused = alice.endpoint.record_principal(own).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SignatureInvalid);

    // Dave has never met her. He can still reject the false claim.
    let taken = dave.endpoint.record_principal(forged.clone()).await;
    assert_eq!(taken.unwrap_err().outcome(), Outcome::SignatureInvalid);
    assert_eq!(outcome_of(&dave, &carol).await, None);
    let refused = dave.endpoint.record_principal(forged).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SignatureInvalid);
}

/// A log and a valid signature by a trusted partner are not an assignment of somebody
/// else's identifier, even before the first introduction. Missing evidence is retryable.
#[tokio::test]
async fn neither_partner_can_take_an_unseen_person_by_answering_first() {
    let home = system_pki();
    let (east, west) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&east, 2, PrincipalKind::Human).await;
    let eve = Member::enroll(&west, 3, PrincipalKind::Human).await;
    alice
        .endpoint
        .trust_partners(Some(home.partners(vec![file(&west), file(&east)])))
        .await
        .unwrap();
    for (person, real, other) in [(&bob, &east, &west), (&eve, &west, &east)] {
        let claim = claimed_by(other, person).await;
        let refused = alice
            .endpoint
            .record_principal(claim.clone())
            .await
            .unwrap_err();
        assert_eq!(refused.outcome(), Outcome::SignatureInvalid);
        let mut missing = person.facts.clone();
        let mut unsigned = missing.credential.statement.clone();
        unsigned.home_nonce = None;
        missing.credential = Signed::sign(unsigned, &real.authority).unwrap();
        let stale = alice
            .endpoint
            .record_principal(missing.clone())
            .await
            .unwrap_err();
        assert_eq!(stale.outcome(), Outcome::PolicyInputStale);
        assert_eq!(
            alice
                .endpoint
                .who(person.principal)
                .await
                .unwrap()
                .credential,
            None
        );
        let mut unlogged = person.facts.clone();
        unlogged.kt.clear();
        let waiting = alice.endpoint.record_principal(unlogged).await.unwrap_err();
        assert_eq!(waiting.outcome(), Outcome::PolicyInputStale);
        assert_eq!(outcome_of(&alice, person).await, None);
        // Even identical installation-local labels cannot hide the foreign home.
        alice
            .endpoint
            .name_own_agent(person.principal, "Operations".into())
            .await
            .unwrap();
        let before = alice.endpoint.who(person.principal).await.unwrap();
        assert_eq!(before.credential, Some((PrincipalKind::Human, real.org)));
        assert!(before.to_string().contains(&real.org.to_string()));
        for again in [claim, missing] {
            assert!(alice.endpoint.record_principal(again).await.is_err());
            assert_eq!(alice.endpoint.who(person.principal).await.unwrap(), before);
        }
    }
}

/// A group invitation can wait for a person whose home is not known yet. Only
/// a verified card allows the introduction to leave the sending device.
#[tokio::test]
async fn a_group_invitation_waits_for_the_home_of_a_stranger() {
    let home = system_pki();
    let (east, west) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let bob = Member::enroll(&east, 2, PrincipalKind::Human).await;
    alice
        .endpoint
        .trust_partners(Some(home.partners(vec![file(&east), file(&west)])))
        .await
        .unwrap();
    let group = alice
        .endpoint
        .create_space(home.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    alice
        .endpoint
        .invite_member(group, bob.principal, None)
        .await
        .unwrap();
    let pending = alice.endpoint.sent_introductions().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].recipient, bob.principal);
    assert!(!pending[0].submitted);
    let mismatch = claimed_by(&west, &bob).await;
    let error = alice.endpoint.record_principal(mismatch).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::SignatureInvalid);
    assert_eq!(alice.endpoint.sent_introductions().await.unwrap(), pending);
    assert!(
        alice
            .endpoint
            .who(bob.principal)
            .await
            .unwrap()
            .credential
            .is_none()
    );
    assert_eq!(outcome_of(&alice, &bob).await, None);
    assert_eq!(alice.endpoint.sent_introductions().await.unwrap(), pending);
}

/// Two partner bridges can bring the same display name on the same platform.
/// The confirmation itself must identify the principal and its home.
#[tokio::test]
async fn equal_platform_names_keep_their_organizations_at_confirmation() {
    let home = system_pki();
    let (east, west) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    alice
        .endpoint
        .trust_partners(Some(home.partners(vec![file(&east), file(&west)])))
        .await
        .unwrap();
    for (org, other, seed) in [(&east, &west, 2), (&west, &east, 3)] {
        let bridge = Member::enroll(org, seed, PrincipalKind::Human).await;
        assert_eq!(outcome_of(&alice, &bridge).await, None);
        let kind = SpaceKind::BridgedPair {
            bridge: bridge.principal,
            platform: "slack".into(),
            platform_user: "Operations".into(),
            linked_principal: None,
            counterpart: alice.principal,
        };
        let space = bridge
            .endpoint
            .create_space(org.template(SpaceTemplate::Team), kind)
            .await
            .unwrap();
        let invitation = bridge
            .endpoint
            .invite(space, alice.principal)
            .await
            .unwrap();
        let decision = rtk_sdk::TypedDecision::AirlockAsk(Box::new(rtk_sdk::AirlockDecision {
            archived: invitation.statement.group.history.weaker_forward_secrecy(),
            space,
            // The rendering must also cover a foreign inviter at the
            // recipient's own sequencer (no foreign broker ID).
            shared_with_partner: false,
            foreign_sequencer: (seed == 2).then_some(invitation.statement.sequencer.unwrap()),
            inviter: alice.endpoint.who(bridge.principal).await.unwrap(),
            direct: false,
            invitation_digest: rtk_proto::tagged_digest("ratatoskr.sdk.invitation", &invitation)
                .unwrap(),
            policy: invitation.statement.policy,
        }));
        let proposal = rtk_sdk::make_proposal(
            alice.principal,
            &decision,
            home.now(),
            invitation.statement.expires,
        )
        .unwrap();
        let text = rtk_sdk::render_proposal(&proposal).unwrap().text;
        assert!(
            text.contains("Operations") && text.contains(&bridge.principal.to_string()),
            "{text}"
        );
        assert!(text.contains("cursor positions"), "{text}");
        assert!(text.contains("revocation identifiers"), "{text}");
        assert!(text.contains(&org.org.to_string()), "{text}");
        assert!(!text.contains(&other.org.to_string()), "{text}");
    }
}

/// A name leads to one org: no partner has the domain of the own one, or of another partner.
#[tokio::test]
async fn a_domain_belongs_to_one_org() {
    let home = system_pki();
    let (partner, other) = (home.separate_org(9), home.separate_org(11));
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let named = |org: &Pki, domain: &str| {
        let mut file = file(org);
        let namespace = rtk_identity::OrgNamespace {
            org: org.org,
            domain: domain.into(),
            root_generation: 0,
        };
        file.broker.anchor.namespace = Some(Signed::sign(namespace, &org.root).unwrap());
        file
    };
    for (partners, trusted) in [
        (vec![named(&partner, common::HANDLE_DOMAIN)], false),
        (
            vec![named(&partner, "one.example"), named(&other, "one.example")],
            false,
        ),
        (
            vec![named(&partner, "one.example"), named(&other, "two.example")],
            true,
        ),
    ] {
        let list = home.partners(partners);
        let taken = alice.endpoint.trust_partners(Some(list)).await;
        let expected = (!trusted).then_some(Outcome::Malformed);
        assert_eq!(taken.err().map(|error| error.outcome()), expected);
    }
}

/// A partner claims Carol first, with a device of its own making and a log longer than hers. It cannot
/// prevent a subsequent introduction by the real Carol.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_cannot_preempt_an_introduction_with_a_longer_log() {
    let home = system_pki();
    let partner = home.separate_org(9);
    let broker = home.sqlite_broker();
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let carol = Member::enroll(&home, 4, PrincipalKind::Human).await;
    let dave = Member::enroll(&home, 5, PrincipalKind::Human).await;

    let mut forged = claimed_by(&partner, &carol).await;
    let key = SigningKey::generate(&mut SeededRng::from_u64(77), KeyClass::Device);
    let mut made_up = forged.chain[0].certificate.statement.clone();
    made_up.device = DeviceId::from_bytes([77; 16]);
    made_up.device_key = key.verifying_key();
    made_up.admitted_by = rtk_proto::Admitter::Device(made_up.device);
    let made_up = Signed::sign(made_up, &key).unwrap();
    forged.chain.truncate(1);
    forged.chain[0].certificate = made_up.clone();
    forged.chain[0].signer = key.verifying_key();
    forged.recovery_key = None;
    forged.recovery_binding = None;
    // A log of its own for this, which grows past the one of Carol's org.
    let grown = home.separate_org(9);
    let mut proof = grown.kt(made_up.statement.clone());
    for _ in 0..16 {
        proof = grown.kt(made_up.statement.clone());
    }
    forged.kt = vec![proof];
    let list = home.partners(vec![file(&partner)]);
    dave.endpoint.trust_partners(Some(list)).await.unwrap();
    let refused = dave.endpoint.record_principal(forged).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::SignatureInvalid);

    introduce(&alice, &carol).await;
    introduce(&alice, &dave).await;
    let mut clients = Vec::new();
    for member in [&alice, &carol, &dave] {
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        clients.push(client);
    }
    let space = alice
        .endpoint
        .create_space(home.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&home, &alice, &clients[0], &carol, space).await;
    // The Welcome introduces Carol to him by her card.
    join(&home, &alice, &clients[0], &dave, space).await;
    let devices = dave.endpoint.space_info(space).await.unwrap().devices;
    assert!(devices.contains(&carol.device));
}

#[tokio::test]
async fn a_signed_removal_survives_an_older_partner_list() {
    let home = system_pki();
    let partner = home.separate_org(9);
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let old = home.partners(vec![file(&partner)]);
    let removal = home.partners(vec![]);
    let endpoint = &alice.endpoint;
    endpoint.trust_partners(Some(old.clone())).await.unwrap();
    endpoint
        .trust_partners(Some(removal.clone()))
        .await
        .unwrap();
    endpoint.trust_partners(None).await.unwrap();
    let error = endpoint.trust_partners(Some(old)).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyInputStale);
    endpoint.trust_partners(Some(removal)).await.unwrap();
    assert!(endpoint.partners().await.unwrap().unwrap().is_empty());
}

#[tokio::test]
async fn a_future_partner_list_cannot_prevent_a_signed_removal() {
    let clock = common::OffClock::default();
    let home = Pki::new(std::sync::Arc::new(clock.clone()));
    let partner = home.separate_org(9);
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let endpoint = &alice.endpoint;
    let list = |partners| {
        Signed::sign(
            rtk_sdk::PartnerList {
                org: home.org,
                partners,
                issued_at: home.now(),
            },
            &home.root,
        )
        .unwrap()
    };
    let old = list(vec![file(&partner)]);
    clock.set(86_400_000);
    let ahead = list(vec![file(&partner)]);
    clock.set(0);
    let refused = endpoint
        .trust_partners(Some(ahead.clone()))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    endpoint.trust_partners(Some(old.clone())).await.unwrap();
    // An installation whose clock was also fast has already remembered the bad date.
    clock.set(86_400_000);
    endpoint.trust_partners(Some(ahead)).await.unwrap();
    clock.set(0);
    endpoint.trust_partners(None).await.unwrap();
    assert_eq!(
        endpoint
            .trust_partners(Some(old.clone()))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    clock.set(1000);
    endpoint.trust_partners(Some(list(vec![]))).await.unwrap();
    assert!(endpoint.partners().await.unwrap().unwrap().is_empty());
    assert_eq!(
        endpoint
            .trust_partners(Some(old))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn signing_rechecks_the_prepared_date_after_confirmation() {
    let home = system_pki();
    let now = home.now();
    let mut list = home.partners(vec![]).statement;
    list.issued_at = now.saturating_add(rtk_types::DurationMs::from_mins(5));
    list.clone().sign(&home.root, now).unwrap();
    list.issued_at = list
        .issued_at
        .saturating_add(rtk_types::DurationMs::from_millis(1));
    assert_eq!(
        list.sign(&home.root, now).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
}

/// A partner's person was let in on a fresh word of their log (§4.3), which is two days old when their
/// journal changes their devices. The change counts: it adds a device to somebody known. For whoever
/// does not know the person yet, the same old word lets nobody in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_known_partners_devices_change_after_the_word_of_their_log_grew_old() {
    use rtk_env::Clock as _;
    use rtk_identity::{DeviceSetChange, IdentityEvent, IdentityRecord};
    let away = rtk_types::DurationMs::from_days(2);
    let start = rtk_env::SystemClock.now().as_millis() - away.as_millis() - 60_000;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(
        rtk_types::Timestamp::from_millis(start),
    ));
    let home = Pki::new(clock.clone());
    let mut partner = home.separate_org(9);
    // One test broker answers for both organizations, so it signs the partner's journals as well.
    partner.broker = home.broker.clone();
    let broker = home.sqlite_broker();
    let alice = Member::enroll(&home, 1, PrincipalKind::Human).await;
    let dave = Member::enroll(&home, 2, PrincipalKind::Human).await;
    let mut carol = Member::enroll(&partner, 3, PrincipalKind::Human).await;
    let lost = carol.link_device(&partner, 4).await;
    for member in [&alice, &dave] {
        let list = home.partners(vec![file(&partner)]);
        member.endpoint.trust_partners(Some(list)).await.unwrap();
    }
    let list = partner.partners(vec![file(&home)]);
    carol.endpoint.trust_partners(Some(list)).await.unwrap();
    introduce(&alice, &carol).await;
    let connect =
        |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (a, c) = (connect(&alice), connect(&carol));
    a.connected(WAIT).await.unwrap();
    c.connected(WAIT).await.unwrap();
    common::direct_space(&home, &alice, &a, &carol).await;
    a.close().await;
    c.close().await;
    let shown = carol.facts.clone();

    clock.advance(away);
    let new = carol.link_device(&partner, 5).await;
    let added = carol.facts.chain.last().unwrap().clone();
    let key = rtk_crypto::KeyStore::signing_key(&*carol.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: carol.principal,
        device: lost.device,
        removed_at: home.now(),
    };
    broker.keep_journal(Vec::new());
    for change in [
        DeviceSetChange::Admitted {
            certificate: added.certificate,
            proof: added.proof,
            signer: added.signer,
        },
        DeviceSetChange::Removed {
            removal: Signed::sign(removal, &key).unwrap(),
            signer: key.verifying_key(),
        },
    ] {
        let event = IdentityEvent::Record(IdentityRecord::DeviceSet(change));
        broker.keep_event(event.to_authority().unwrap()).unwrap();
    }
    let a = connect(&alice);
    a.connected(WAIT).await.unwrap();
    alice.endpoint.sync_member_identities(&a).await.unwrap();
    let devices = alice.endpoint.identity_devices(carol.principal).await;
    let active: Vec<_> = devices
        .unwrap()
        .into_iter()
        .map(|held| held.statement.device)
        .collect();
    assert!(active.contains(&carol.device), "{active:?}");
    assert!(active.contains(&new.device), "{active:?}");
    assert!(!active.contains(&lost.device), "{active:?}");
    a.close().await;

    // What Alice was shown then lets Carol in nowhere now. A fresh word of the log does.
    let refused = dave.endpoint.record_principal(shown.clone()).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyInputStale);
    let mut fresh = shown;
    fresh.kt.push(partner.kt_current(carol.principal));
    dave.endpoint.record_principal(fresh).await.unwrap();
}
