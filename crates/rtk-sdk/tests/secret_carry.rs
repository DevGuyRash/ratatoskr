//! S1 carry (PRD §7.11 "Three ways to carry a secret" and its S1 sequence): a carrier holding
//! `secret:share` where the message is forwards a `secret` message whose envelope is sealed to
//! the final user's custodian key unchanged, into a space with that user. The carrier holds
//! nothing that opens it; the final user's endpoint hands that same envelope to its custodian.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
mod enrollment {
    //! What the deployment enrolls its members with.
    use super::sdk::{Member, Pki};
    pub async fn enroll_custody(
        pki: &Pki,
        seed: u64,
        kind: rtk_proto::PrincipalKind,
        custody: rtk_types::KeyCustody,
    ) -> Member {
        Member::enroll_with_custody(pki, seed, kind, pki.feeds(1), custody).await
    }
}
#[path = "common/gifts.rs"]
mod gifts;
#[path = "common/mod.rs"]
mod sdk;
use deployment::Deployment;
use rtk_proto::{Payload, PrincipalKind, SecretEnvelope, SecretPayload};
use rtk_sdk::{AuthorityRules, Compose};
use rtk_types::{DurationMs, HasOutcome, KeyCustody, Outcome};
use sdk::{Member, WAIT, close_broker_client, eventually, introduce};

async fn carry(revoke: bool) {
    let world = Deployment::start().await;
    let pki = &world.pki;
    let creator = world
        .member(7101, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    let carrier = world
        .member(7102, PrincipalKind::Agent, KeyCustody::PrincipalHeld)
        .await;
    let user = world
        .member(7103, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    for (a, b) in [(&creator, &carrier), (&carrier, &user), (&creator, &user)] {
        introduce(a, b).await;
    }
    let creators = world.client(&creator).await;
    let carriers = world.client(&carrier).await;
    let users = world.client(&user).await;
    let handoff = world
        .team((&creator, &creators), &[(&carrier, &carriers)])
        .await;
    let delivery = world.team((&carrier, &carriers), &[(&user, &users)]).await;
    gifts::read((&carrier, &carriers), &creator, handoff).await;
    let mut rights = creator
        .endpoint
        .authority_view(handoff, creator.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("secret:create").unwrap());
    let grant = creator
        .endpoint
        .publish_authority(
            handoff,
            creator.principal,
            AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    creators.wait_accepted(grant, WAIT).await.unwrap();
    // The creator seals the value to the final user's custodian key, not the carrier's.
    let custodian = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(7104));
    let envelope =
        rtk_crypto::hpke_seal(&custodian.public_key(), b"custody", b"", b"sealed value").unwrap();
    let authority = creator
        .endpoint
        .sign_onward_authority(
            [71; 32],
            rtk_types::Generation(1),
            handoff,
            rtk_proto::IngestOrigin::Import,
            [11; 32],
            Some(vec![user.device]),
        )
        .await
        .unwrap();
    let handle = rtk_types::SecretHandle::new(
        authority.statement.handle().unwrap(),
        "carried handle".into(),
        rtk_types::SecretKind::Token,
        Vec::new(),
        None,
        pki.now().saturating_add(DurationMs::from_days(1)),
        Vec::new(),
    );
    let sealed = SecretPayload {
        handle,
        envelopes: vec![SecretEnvelope {
            device: user.device,
            custodian_key: custodian.public_key(),
            envelope: envelope.clone(),
        }],
        policy: vec![7, 1, 0, 4],
        authority: Some(authority),
    };
    let thread = creator
        .endpoint
        .space_info(handoff)
        .await
        .unwrap()
        .main_thread;
    let sent = creator
        .endpoint
        .send(Compose::new(
            handoff,
            thread,
            Payload::Secret(sealed.clone()),
        ))
        .await
        .unwrap();
    creators.wait_accepted(sent, WAIT).await.unwrap();
    let source = creator.endpoint.sent_ref(sent).await.unwrap();
    eventually(&carrier.endpoint, || async {
        carrier.endpoint.visible_message(source).await.is_ok()
    })
    .await;
    // Nothing in it is sealed to the carrier.
    assert_eq!(
        carrier
            .endpoint
            .secret_for_custodian(source, custodian.public_key())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotVisible
    );
    let thread = carrier
        .endpoint
        .space_info(delivery)
        .await
        .unwrap()
        .main_thread;
    // Handing a secret onward needs `secret:share` where it is (§7.11), on every surface: the
    // carrier's role in the creator's space does not hold it, and nothing moves.
    let share = |endpoint: &rtk_sdk::Endpoint| {
        let endpoint = endpoint.clone();
        async move {
            endpoint
                .secret_gate_state(handoff, "secret:share".into())
                .await
                .unwrap()
                .authority_allowed
        }
    };
    assert!(!share(&carrier.endpoint).await);
    assert_eq!(
        carrier
            .endpoint
            .forward_sealed_secret(source, delivery, thread)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    // The creator grants it.
    let mut rights = creator
        .endpoint
        .authority_view(handoff, carrier.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("secret:share").unwrap());
    let granted = creator
        .endpoint
        .publish_authority(
            handoff,
            carrier.principal,
            AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    creators.wait_accepted(granted, WAIT).await.unwrap();
    eventually(&carrier.endpoint, || share(&carrier.endpoint)).await;
    let mut silent = sealed.clone();
    silent.authority = None;
    let no_permission = gifts::post((&creator, &creators), handoff, silent).await;
    eventually(&carrier.endpoint, || async {
        carrier
            .endpoint
            .visible_message(no_permission)
            .await
            .is_ok()
    })
    .await;
    assert_eq!(
        carrier
            .endpoint
            .forward_sealed_secret(no_permission, delivery, thread)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    gifts::vouched((&creator, &creators)).await;
    gifts::read((&carrier, &carriers), &creator, handoff).await;
    // The first forward asks the maker, who did not know of this carrier. The gift waits there.
    let (forwarded, confirmed) = carrier
        .endpoint
        .forward_sealed_secret(source, delivery, thread)
        .await
        .unwrap();
    assert!(!confirmed);
    carriers.wait_accepted(forwarded, WAIT).await.unwrap();
    let forwarded = carrier.endpoint.sent_ref(forwarded).await.unwrap();
    assert_eq!(forwarded.space, delivery);
    let disclosures = carrier
        .endpoint
        .disclosures(handoff, None, 32)
        .await
        .unwrap();
    assert!(disclosures.iter().any(|row| {
        let d = &row.intent.statement;
        d.object == rtk_proto::DisclosedObject::Message(source)
            && d.path == rtk_proto::DisclosurePath::SecretCarry
            && d.recipient_class == rtk_proto::RecipientClass::Custodian
            && d.expiry == Some(sealed.handle.expiry())
    }));
    eventually(&user.endpoint, || async {
        user.endpoint.visible_message(forwarded).await.is_ok()
    })
    .await;
    // The final user's endpoint receives the creator's envelope unchanged.
    let received = user
        .endpoint
        .secret_for_custodian(forwarded, custodian.public_key())
        .await
        .unwrap();
    assert_eq!(received.payload().handle, sealed.handle);
    assert_eq!(received.payload().policy, sealed.policy);
    assert_eq!(received.payload().envelopes, sealed.envelopes);
    let delivered = received.payload().authority.as_ref().unwrap();
    let public = delivered.verify(&creator.endpoint.device_key()).unwrap();
    assert_ne!(public.space, handoff);
    assert_eq!(public.after, rtk_types::Seq(0));
    assert!(public.forward_signature.is_none());
    assert_eq!(received.payload().envelopes[0].envelope, envelope);
    let gift = rtk_sdk::SecretGift::new(public, sealed.handle.expiry()).unwrap();
    assert!(user.endpoint.space_info(handoff).await.is_err());
    gifts::read((&user, &users), &carrier, delivery).await;
    assert!(
        user.endpoint
            .received_secrets()
            .await
            .unwrap()
            .iter()
            .any(|row| row.gift == gift && row.message == forwarded)
    );
    assert!(user.endpoint.carried_proof(gift).await.is_err());
    for word in carrier.endpoint.vouch_for_secrets().await.unwrap() {
        carriers.wait_accepted(word, WAIT).await.unwrap();
    }
    gifts::read((&creator, &creators), &carrier, handoff).await;
    eventually(&creator.endpoint, || async {
        gifts::vouched((&creator, &creators)).await > 0
    })
    .await;
    gifts::read((&carrier, &carriers), &creator, handoff).await;
    eventually(&carrier.endpoint, || async {
        gifts::vouched((&carrier, &carriers)).await > 0
    })
    .await;
    gifts::read((&user, &users), &carrier, delivery).await;
    eventually(&user.endpoint, || async {
        matches!(
            gifts::standing(&user, gift).await,
            rtk_sdk::SecretStanding::Stands { .. }
        )
    })
    .await;
    // The test ciphertext carries no real policy or pinned maker key.
    #[cfg(feature = "secret-driver")]
    {
        let identity = rtk_custodian::protocol::CustodianIdentity {
            custodian_key: custodian.public_key(),
            statement_key: user.endpoint.device_key(),
            earlier: Vec::new(),
        };
        let refused =
            rtk_sdk::secret_driver::verify(&user.endpoint, identity, gift, forwarded, None)
                .await
                .err()
                .expect("a proof cannot make an invalid policy usable");
        assert_eq!(refused.outcome(), Outcome::Malformed);
    }
    // A rotated destination asks through the same carrier. Only the maker
    // answers and no new message of kind secret comes into existence.
    let next =
        rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(7105)).public_key();
    user.endpoint
        .request_secret_delivery(forwarded, next)
        .await
        .unwrap();
    eventually(&creator.endpoint, || async {
        !creator
            .endpoint
            .secret_delivery_requests()
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    assert!(
        carrier
            .endpoint
            .secret_delivery_requests()
            .await
            .unwrap()
            .is_empty()
    );
    let request = creator
        .endpoint
        .secret_delivery_requests()
        .await
        .unwrap()
        .remove(0);
    let mut renewed = sealed.envelopes[0].clone();
    renewed.custodian_key = next;
    renewed.envelope = rtk_crypto::hpke_seal(&next, b"custody", b"", b"sealed value").unwrap();
    creator
        .endpoint
        .answer_secret_delivery(request, Some(renewed.clone()))
        .await
        .unwrap();
    eventually(&user.endpoint, || async {
        user.endpoint
            .secret_for_custodian(forwarded, next)
            .await
            .is_ok_and(|p| p.payload().envelopes == [renewed.clone()])
    })
    .await;
    // A message that is not a secret is not forwarded as one.
    let text = creator
        .endpoint
        .send(Compose::new(
            handoff,
            creator
                .endpoint
                .space_info(handoff)
                .await
                .unwrap()
                .main_thread,
            Payload::Text(rtk_proto::TextPayload {
                text: "not a secret".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    creators.wait_accepted(text, WAIT).await.unwrap();
    let text = creator.endpoint.sent_ref(text).await.unwrap();
    eventually(&carrier.endpoint, || async {
        carrier.endpoint.visible_message(text).await.is_ok()
    })
    .await;
    assert_eq!(
        carrier
            .endpoint
            .forward_sealed_secret(text, delivery, thread)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    // A message with a burn class is not forwarded: its copy would outlive the burn.
    let mut burning = Compose::new(
        handoff,
        creator
            .endpoint
            .space_info(handoff)
            .await
            .unwrap()
            .main_thread,
        Payload::Secret(sealed.clone()),
    );
    burning.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let burning = creator.endpoint.send(burning).await.unwrap();
    creators.wait_accepted(burning, WAIT).await.unwrap();
    let burning = creator.endpoint.sent_ref(burning).await.unwrap();
    eventually(&carrier.endpoint, || async {
        carrier
            .endpoint
            .forward_sealed_secret(burning, delivery, thread)
            .await
            .err()
            .is_some_and(|error| error.outcome() == Outcome::PolicyDenied)
    })
    .await;
    // Only the maker can refresh the outside holder's proof. Burning the
    // original ends the carried copy without joining the first space.
    let expected = if revoke {
        creators
            .revoke_secret(handoff, gift.handle, None)
            .await
            .unwrap();
        rtk_sdk::SecretEnd::Revoked { burned: false }
    } else {
        gifts::burn((&creator, &creators), source).await;
        rtk_sdk::SecretEnd::Burned
    };
    gifts::read((&creator, &creators), &creator, handoff).await;
    gifts::vouched((&creator, &creators)).await;
    gifts::read((&carrier, &carriers), &creator, handoff).await;
    gifts::vouched((&carrier, &carriers)).await;
    gifts::read((&user, &users), &carrier, delivery).await;
    assert_eq!(
        gifts::standing(&user, gift).await,
        rtk_sdk::SecretStanding::Ended(expected)
    );
    assert!(user.endpoint.space_info(handoff).await.is_err());
    for client in [creators, carriers, users] {
        close_broker_client(client).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carrier_forwards_a_sealed_envelope_unchanged_on_sqlite() {
    carry(false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outside_holder_learns_revocation_without_joining_the_source() {
    carry(true).await;
}
