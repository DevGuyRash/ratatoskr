//! Device claims are authenticated context, never grants of admission authority (§4.3).
mod common;
#[path = "common/damage.rs"]
mod damage;

use common::{Member, WAIT, introduce, join};
use rtk_crypto::{KeyClass, KeyStore, StatementClass};
use rtk_identity::{AdmissionRight, CommitterAdmission};
use rtk_policy::SpaceTemplate;
use rtk_proto::{KeyPackageRef, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, JoinDecision, SpaceKind, SpaceState};
use rtk_types::{HasOutcome, OpClass, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_current_committing_device_can_authenticate_a_claim() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 7501, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7502, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let claim = CommitterAdmission {
        space,
        candidate_principal: bob.principal,
        committer_principal: alice.principal,
        committer: alice.device,
        right: AdmissionRight::Invite,
        key_package_ref: KeyPackageRef([23; 32]),
        policy_generation: 1,
    };
    // A hostile broker can still produce its former statement class, but it grants no right.
    let broker_claim = Signed {
        signature: pki
            .broker
            .sign(
                StatementClass::new(
                    "ratatoskr.identity.admission-authorization",
                    KeyClass::Broker,
                ),
                &claim,
            )
            .unwrap(),
        statement: claim.clone(),
    };
    assert_eq!(
        bob.endpoint
            .record_committer_admission(broker_claim)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let other_key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let forged = Signed::sign(claim.clone(), &other_key).unwrap();
    assert_eq!(
        bob.endpoint
            .record_committer_admission(forged)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let signed = Signed::sign(claim, &key).unwrap();
    bob.endpoint
        .record_committer_admission(signed.clone())
        .await
        .unwrap();
    let removal = Signed::sign(
        rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: alice.principal,
            device: alice.device,
            removed_at: pki.now(),
        },
        &key,
    )
    .unwrap();
    bob.endpoint
        .record_device_removal(removal, key.verifying_key())
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .record_committer_admission(signed)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted,
        "a previously valid claim cannot resurrect a revoked committer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_claims_for_other_packages_and_generations_cannot_replace_the_pending_add() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7511, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7512, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 7513, PrincipalKind::Human).await;
    for (a, b) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(a, b).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    b.close().await;
    let before = bob.endpoint.space_info(space).await.unwrap();
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("Carol consents")
    };
    let package = offer.consent.statement.key_package_ref;
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    let commit_seq = a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let deliveries: Vec<_> = broker
        .log(space)
        .await
        .into_iter()
        .filter(|d| d.annotation.statement.seq > before.cursor)
        .collect();
    let commit = deliveries
        .iter()
        .find(|d| d.annotation.statement.seq == commit_seq)
        .unwrap()
        .clone();
    assert_eq!(commit.header.statement.op_class, OpClass::Membership);
    for delivery in deliveries
        .into_iter()
        .filter(|d| d.annotation.statement.seq < commit_seq)
    {
        let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
        assert!(reports.iter().all(|r| r.denial.is_none()));
    }
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let generation = commit.header.statement.policy_generation.0;
    for (key_package_ref, policy_generation) in [
        (KeyPackageRef([24; 32]), generation),
        (package, generation + 1),
    ] {
        let unrelated = Signed::sign(
            CommitterAdmission {
                space,
                candidate_principal: carol.principal,
                committer_principal: alice.principal,
                committer: alice.device,
                right: AdmissionRight::Invite,
                key_package_ref,
                policy_generation,
            },
            &key,
        )
        .unwrap();
        bob.endpoint
            .record_committer_admission(unrelated)
            .await
            .unwrap();
    }
    let database = rusqlite::Connection::open(&bob.db).unwrap();
    let mut rows = database
        .prepare("SELECT key,value FROM sdk_records WHERE kind='admission'")
        .unwrap();
    let admission_key = rows
        .query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .find_map(|(key, value)| {
            let signed: Signed<CommitterAdmission> = rtk_codec::from_slice(&value).unwrap();
            (signed.statement.candidate_principal == carol.principal
                && signed.statement.key_package_ref == package
                && signed.statement.policy_generation == generation)
                .then_some(key)
        })
        .unwrap();
    let damaged = damage::DamagedBody::record_changed(
        &bob,
        "admission",
        admission_key,
        damage::alter_signature::<CommitterAdmission>,
    );
    let error = bob
        .endpoint
        .process_delivery(commit.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damaged.lift();
    let reports = bob.endpoint.process_delivery(commit).await.unwrap();
    assert!(reports.iter().all(|r| r.denial.is_none()));
    let after = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(after.state, SpaceState::Active);
    assert_eq!(after.epoch, before.epoch + 1);
    assert!(after.members.contains(&carol.principal));
    assert_eq!(
        bob.endpoint
            .invite(space, alice.principal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "receiving valid claims does not give Bob the invite right"
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_carriers_cannot_poison_another_space_or_committer() {
    #[derive(serde::Serialize)]
    struct Carrier {
        egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
        consent: Signed<rtk_proto::JoinConsent>,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        committer: Signed<CommitterAdmission>,
        join_intent: Option<Signed<rtk_sdk::JoinIntent>>,
        /// The committer's posture, for the space's floor.
        admitter: Option<Signed<rtk_sdk::MemberPosture>>,
    }
    for same_space in [false, true] {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, 7561, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, 7562, PrincipalKind::Human).await;
        let carol = Member::enroll(&pki, 7563, PrincipalKind::Human).await;
        let dave = Member::enroll(&pki, 7564, PrincipalKind::Human).await;
        for (a, b) in [
            (&alice, &bob),
            (&alice, &carol),
            (&alice, &dave),
            (&bob, &dave),
        ] {
            introduce(a, b).await;
        }
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        let d = BrokerClient::start(dave.endpoint.clone(), broker.connector());
        for client in [&a, &b, &d] {
            client.connected(WAIT).await.unwrap();
        }
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&pki, &alice, &a, &dave, space).await;
        join(&pki, &alice, &a, &bob, space).await;
        let attack_space = if same_space {
            space
        } else {
            let other = dave
                .endpoint
                .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
                .await
                .unwrap();
            join(&pki, &dave, &d, &bob, other).await;
            other
        };
        if same_space {
            let grant = alice
                .endpoint
                .publish_authority(
                    space,
                    dave.principal,
                    rtk_sdk::AuthorityRules {
                        rights: Some(
                            ["send", "invite"]
                                .into_iter()
                                .map(|right| rtk_policy::Right::new(right).unwrap())
                                .collect(),
                        ),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let seq = a.wait_accepted(grant, WAIT).await.unwrap();
            for member in [&bob, &dave] {
                common::eventually(&member.endpoint, || async {
                    member.endpoint.space_info(space).await.unwrap().cursor >= seq
                })
                .await;
            }
        }
        b.close().await;
        let before = bob.endpoint.space_info(space).await.unwrap();
        let attack_before = bob.endpoint.space_info(attack_space).await.unwrap().cursor;
        let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
        let JoinDecision::Offer(offer) = carol
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap()
        else {
            panic!("offer")
        };
        let package = offer.consent.statement.key_package_ref;
        let key = dave
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        let forged = Carrier {
            admitter: dave.endpoint.posture(dave.device).await.unwrap(),
            egress: None,
            join_intent: None,
            consent: Signed::sign(
                rtk_proto::JoinConsent {
                    space: attack_space,
                    key_package_ref: package,
                    inviter_principal: dave.principal,
                    expiry: pki
                        .now()
                        .saturating_add(rtk_types::DurationMs::from_hours(1)),
                    redemption: None,
                },
                &key,
            )
            .unwrap(),
            certificate: dave.facts.chain[0].certificate.clone(),
            committer: Signed::sign(
                CommitterAdmission {
                    space: attack_space,
                    candidate_principal: dave.principal,
                    committer_principal: dave.principal,
                    committer: dave.device,
                    right: AdmissionRight::Invite,
                    key_package_ref: package,
                    policy_generation: dave
                        .endpoint
                        .space_info(attack_space)
                        .await
                        .unwrap()
                        .policy_generation
                        .0,
                },
                &key,
            )
            .unwrap(),
        };
        let thread = dave
            .endpoint
            .space_info(attack_space)
            .await
            .unwrap()
            .main_thread;
        let attack = dave
            .endpoint
            .send(rtk_sdk::Compose::new(
                attack_space,
                thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: "rtk-sdk.admission".into(),
                    body: rtk_codec::to_vec(&(rtk_codec::RECORD_VERSION, &forged)).unwrap(),
                }),
            ))
            .await
            .unwrap();
        let attack_seq = d.wait_accepted(attack, WAIT).await.unwrap();
        if same_space {
            for delivery in broker.log(space).await.into_iter().filter(|d| {
                d.annotation.statement.seq > before.cursor
                    && d.annotation.statement.seq <= attack_seq
            }) {
                bob.endpoint.process_delivery(delivery).await.unwrap();
            }
        }
        if !same_space {
            for delivery in broker.log(attack_space).await.into_iter().filter(|d| {
                d.annotation.statement.seq > attack_before
                    && d.annotation.statement.seq <= attack_seq
            }) {
                bob.endpoint.process_delivery(delivery).await.unwrap();
            }
        }
        let pending = alice.endpoint.admit(*offer).await.unwrap();
        let commit_seq = a.wait_accepted(pending.commit, WAIT).await.unwrap();
        for delivery in broker.log(space).await.into_iter().filter(|d| {
            d.annotation.statement.seq > before.cursor && d.annotation.statement.seq <= commit_seq
        }) {
            bob.endpoint.process_delivery(delivery).await.unwrap();
        }
        // Bob never met Carol, and learned from the Add's own admission data who that is.
        let after = bob.endpoint.space_info(space).await.unwrap();
        assert_eq!(after.state, SpaceState::Active);
        assert_eq!(after.epoch, before.epoch + 1);
        assert!(after.members.contains(&carol.principal));
        a.close().await;
        d.close().await;
    }
}

/// Alice's direct space with a device whose client keeps to no rule but MLS's own.
struct Pair {
    pki: common::Pki,
    broker: common::SqliteBroker,
    alice: Member,
    a: BrokerClient,
    raw: common::raw::RawDevice,
    space: rtk_types::SpaceId,
}
impl Pair {
    async fn new(seed: u64) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let mut raw = common::raw::RawDevice::new(&pki, seed + 1);
        alice
            .endpoint
            .record_principal(raw.facts.clone())
            .await
            .unwrap();
        raw.know(&alice.facts);
        broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        let rtk_sdk::DirectSpace::Proposed { space, invitation } = alice
            .endpoint
            .open_direct(
                pki.template(SpaceTemplate::Direct),
                raw.principal,
                true,
                None,
            )
            .await
            .unwrap()
        else {
            panic!("proposal")
        };
        let offer = raw.offer(&pki, *invitation);
        let pending = alice.endpoint.admit(offer).await.unwrap();
        a.wait_accepted(pending.commit, WAIT).await.unwrap();
        raw.join(&pki, &alice.endpoint.welcome(pending).await.unwrap());
        Self {
            pki,
            broker,
            alice,
            a,
            raw,
            space,
        }
    }
    /// The header of the other device's first commit.
    async fn header(&self) -> rtk_proto::PublicHeader {
        let info = self.alice.endpoint.space_info(self.space).await.unwrap();
        let request = rtk_types::RequestId::from_bytes([75; 16]);
        rtk_proto::PublicHeader {
            space: self.space,
            thread: info.main_thread,
            sender_device: self.raw.device,
            kind: rtk_types::Kind::Control,
            op_class: OpClass::Membership,
            request_id: request,
            parent_request: None,
            ancestry_digest: rtk_proto::AncestryDigest::root(&self.space, &request),
            hop_count: 0,
            claimed_state_change: None,
            claim_generation: rtk_types::Generation(0),
            size_bucket: rtk_proto::SizeBucket(0),
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake_requested: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
            budget_claim: None,
            burn_class: Default::default(),
            retention_class: Default::default(),
            effect_class: None,
            idempotency_key: rtk_proto::IdempotencyKey([75; 16]),
            file_commitment: None,
            content_commitment: rtk_crypto::ContentCommitment([0; 32]),
            policy_generation: info.policy_generation,
            capability_ref: None,
            prev_link: rtk_proto::ChainLink::GENESIS,
        }
    }
    /// The broker sequences the other device's commit, and Alice's device refuses it before it
    /// merges anything. Its position.
    async fn refuses(&self, send: rtk_proto::SendMessage) -> rtk_types::Seq {
        let before = self.alice.endpoint.space_info(self.space).await.unwrap();
        let accepted = self.broker.sequence_raw(self.raw.device, send).await;
        let accepted: rtk_proto::SendAccepted = accepted.open().unwrap();
        let seq = accepted.annotation.statement.seq;
        common::eventually(&self.alice.endpoint, || async {
            self.alice
                .endpoint
                .space_info(self.space)
                .await
                .unwrap()
                .cursor
                >= seq
        })
        .await;
        let after = self.alice.endpoint.space_info(self.space).await.unwrap();
        assert_eq!(after.state, SpaceState::Contradicted);
        assert_eq!(after.epoch, before.epoch);
        assert!(after.devices.contains(&self.alice.device));
        seq
    }
}

/// PRD §4.3, §7.7: that a member had no right to what it committed is known only from what the
/// host delivered, so the commit is refused and the space stops, and nobody is named. The person
/// is told whose commit it was, and that this proves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_holder_cannot_remove_a_peer_without_that_peers_rejoin_consent() {
    let mut w = Pair::new(7581).await;
    // Both direct-space principals hold invite. It authorizes Add and consented recovery,
    // not removal of the other principal on the inviter's initiative (§12.2, §4.6).
    let header = w.header().await;
    let send = w.raw.remove(&w.pki, w.space, header, w.alice.device);
    w.refuses(send).await;
    let trouble = w.alice.endpoint.trouble(w.space).await.unwrap();
    let (fork, _) = trouble.contradiction.unwrap();
    assert_eq!(fork.response, None, "{}", fork.kind);
    assert_eq!(trouble.disputed_with, [w.raw.principal].into());
    let what = rtk_sdk::Acknowledge::Contradiction(w.space);
    let proposal = w.alice.endpoint.propose_acknowledgment(what).await.unwrap();
    let shown = w.alice.endpoint.proposal(proposal).await.unwrap().text;
    assert!(shown.contains(&w.raw.principal.to_string()), "{shown}");
    assert!(shown.contains("proves nothing"), "{shown}");
    w.a.close().await;
}

/// PRD §6.11, §7.7: the lock of a direct space is in every member's MLS state, and the commit that
/// breaks it is signed. That names its committer without anybody else's word.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_adds_a_third_person_to_a_direct_space_is_named() {
    let mut w = Pair::new(7585).await;
    let mut third = common::raw::RawDevice::new(&w.pki, 7587);
    w.alice
        .endpoint
        .record_principal(third.facts.clone())
        .await
        .unwrap();
    w.raw.know(&third.facts);
    let package = third.package(&w.pki);
    let header = w.header().await;
    let send = w
        .raw
        .add_against_the_lock(&w.pki, w.space, header, &package);
    let seq = w.refuses(send).await;
    assert_eq!(
        w.alice.endpoint.fork_response(w.space).await.unwrap(),
        rtk_sdk::ForkResponse::MemberReinitialize {
            member: w.raw.principal,
            checkpoint: rtk_types::Seq(seq.0 - 1),
        }
    );
    w.a.close().await;
}

/// PRD §7.7: the evidence identifies who conflicted. A host that damages what a member needs to
/// judge an honest commit stops that member, and cannot make it blame the committer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_refused_for_what_the_host_damaged_names_nobody() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7591, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7592, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 7593, PrincipalKind::Human).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let head = alice.endpoint.space_info(space).await.unwrap().cursor;
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= head
    })
    .await;
    // Bob reads the rest as the host hands it to him.
    b.close().await;
    let before = bob.endpoint.space_info(space).await.unwrap();
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("offer")
    };
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    let commit = a.wait_accepted(pending.commit, WAIT).await.unwrap();
    for mut delivery in broker.log(space).await.into_iter().filter(|d| {
        d.annotation.statement.seq > before.cursor && d.annotation.statement.seq <= commit
    }) {
        // The broker's signature does not cover the ciphertext.
        if delivery.header.statement.op_class != OpClass::Membership {
            *delivery.mls.last_mut().unwrap() ^= 1;
        }
        bob.endpoint.process_delivery(delivery).await.unwrap();
    }
    let after = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(after.state, SpaceState::Contradicted);
    assert_eq!(after.epoch, before.epoch);
    let trouble = bob.endpoint.trouble(space).await.unwrap();
    let (fork, _) = trouble.contradiction.unwrap();
    assert_eq!(fork.response, None, "{}", fork.kind);
    a.close().await;
}

/// How a host keeps an administrator's right from counting at one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Misdated {
    /// It stamps the commit after the role it rests on has run out.
    Commit,
    /// It stamps the role itself after its own end.
    Role,
    /// It stamps a grant after its end, so that the member refuses the grant and holds nothing of
    /// it.
    Grant,
    /// It stamps the role late, and an epoch begins before the commit.
    RoleBeforeAnEpoch,
}

/// PRD §7.7: the times a host signs prove nothing against a member. An administrator whose right
/// runs out later removes somebody, and the host dates what Carol gets so that the right does not
/// count when she judges the commit. She stops, and is told of a dispute with Bob, not of a fault.
async fn blames_nobody(seed: u64, case: Misdated) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, seed + 2, PrincipalKind::Human).await;
    let dave = Member::enroll(&pki, seed + 3, PrincipalKind::Human).await;
    let erin = Member::enroll(&pki, seed + 4, PrincipalKind::Human).await;
    let all = [&alice, &bob, &carol, &dave, &erin];
    for (at, one) in all.iter().enumerate() {
        for other in &all[at + 1..] {
            introduce(one, other).await;
        }
    }
    let clients =
        all.map(|member| BrokerClient::start(member.endpoint.clone(), broker.connector()));
    for client in &clients {
        client.connected(WAIT).await.unwrap();
    }
    let [a, b, c, d, e] = clients;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    for member in [&bob, &carol, &dave, &erin] {
        join(&pki, &alice, &a, member, space).await;
    }
    let at_most = |member: &Member| {
        let endpoint = member.endpoint.clone();
        async move { endpoint.space_info(space).await.unwrap().cursor }
    };
    // A device that is not sure of its own state names nobody anyhow, so Carol is.
    common::eventually(&carol.endpoint, || async {
        carol.endpoint.state_confirmation(space).await.unwrap()
            == rtk_sdk::StateConfirmation::Confirmed
    })
    .await;
    // Carol reads the rest as the host hands it to her.
    c.close().await;
    let read = at_most(&carol).await;
    let expires = pki
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(2));
    let admin = || [rtk_policy::Right::new("space:admin").unwrap()].into();
    let log = broker.log(space).await.len();
    if case == Misdated::Grant {
        // The in-test broker keeps no fence for grants, so the endpoint issues it alone.
        alice
            .endpoint
            .issue_grant(
                space,
                bob.principal,
                bob.endpoint.device_key(),
                admin(),
                expires,
                None,
            )
            .await
            .unwrap();
        a.flush();
    } else {
        let role = alice
            .endpoint
            .write_role(
                space,
                rtk_sdk::RoleWrite {
                    role: "deputy".into(),
                    expected: rtk_types::Generation(0),
                    rights: admin(),
                    constraints: Default::default(),
                    holders: [bob.principal].into(),
                    parents: vec![],
                    expires: Some(expires),
                    reason: "while Alice is away".into(),
                    stop: Default::default(),
                },
                rtk_sdk::RoleMutation::Create,
            )
            .await
            .unwrap();
        a.wait_accepted(role, WAIT).await.unwrap();
    }
    common::eventually(&alice.endpoint, || async {
        broker.log(space).await.len() > log
    })
    .await;
    let given = broker.log(space).await[log].annotation.statement.seq;
    if case == Misdated::RoleBeforeAnEpoch {
        let removal = alice
            .endpoint
            .remove_device(space, erin.device)
            .await
            .unwrap();
        a.wait_accepted(removal, WAIT).await.unwrap();
    }
    let head = broker
        .log(space)
        .await
        .last()
        .unwrap()
        .annotation
        .statement
        .seq;
    common::eventually(&bob.endpoint, || async { at_most(&bob).await >= head }).await;
    let removal = bob
        .endpoint
        .remove_device(space, dave.device)
        .await
        .unwrap();
    let removal = b.wait_accepted(removal, WAIT).await.unwrap();
    let late = expires.saturating_add(rtk_types::DurationMs::from_mins(1));
    let from = match case {
        Misdated::Commit => removal,
        Misdated::Role | Misdated::Grant | Misdated::RoleBeforeAnEpoch => given,
    };
    for mut delivery in broker.log(space).await {
        let seq = delivery.annotation.statement.seq;
        if seq <= read || seq > removal {
            continue;
        }
        // A broker dates nothing before the item it follows.
        if seq >= from {
            let mut stamped = delivery.annotation.statement.clone();
            stamped.delivered_at = late;
            delivery.annotation = Signed::sign(stamped, &pki.broker).unwrap();
        }
        carol.endpoint.process_delivery(delivery).await.unwrap();
    }
    let trouble = carol.endpoint.trouble(space).await.unwrap();
    let (fork, _) = trouble
        .contradiction
        .expect("Carol can't accept the commit");
    assert_eq!(fork.response, None, "{}: {case:?}", fork.kind);
    assert_eq!(trouble.disputed_with, [bob.principal].into(), "{case:?}");
    for client in [a, b, d, e] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_is_not_blamed_for_a_commit_dated_late() {
    blames_nobody(7601, Misdated::Commit).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_is_not_blamed_for_a_role_dated_late() {
    blames_nobody(7611, Misdated::Role).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_is_not_blamed_for_a_grant_dated_late() {
    blames_nobody(7621, Misdated::Grant).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_is_not_blamed_for_a_role_dated_late_before_an_epoch() {
    blames_nobody(7631, Misdated::RoleBeforeAnEpoch).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incompatible_controls_stop_before_consent_and_before_add() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 7601, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7602, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let controls: rtk_types::CapabilityId = "space.controls/2".parse().unwrap();
    let future: rtk_types::CapabilityId = "space.controls/3".parse().unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    assert!(invitation.statement.group.required.contains(&controls));
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    for replacement in [None, Some(future)] {
        let mut changed = invitation.statement.clone();
        changed.group.required.remove(&controls);
        changed.group.required.extend(replacement.clone());
        let signed = Signed::sign(changed, &key).unwrap();
        assert_eq!(
            bob.endpoint
                .consider_invitation(signed)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::UnsupportedRequirement {
                id: replacement.unwrap_or_else(|| controls.clone())
            }
        );
        assert!(bob.endpoint.airlock().await.unwrap().is_empty());
    }
    let mut strict = invitation.statement.clone();
    strict.group.required_proven.insert(controls.clone());
    assert_eq!(
        bob.endpoint
            .consider_invitation(Signed::sign(strict, &key).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedRequirement {
            id: controls.clone()
        }
    );
    assert!(matches!(
        bob.endpoint.consider_invitation(invitation).await.unwrap(),
        JoinDecision::Offer(_)
    ));

    // An invitee may skip its own checks. The inviter must check the actual signed leaf.
    let mut raw = common::raw::RawDevice::new(&pki, 7603);
    alice
        .endpoint
        .record_principal(raw.facts.clone())
        .await
        .unwrap();
    raw.know(&alice.facts);
    let broker = pki.sqlite_broker();
    broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let invitation = alice.endpoint.invite(space, raw.principal).await.unwrap();
    assert!(raw.supported.remove(&controls));
    let incomplete = raw.offer(&pki, invitation.clone());
    assert_eq!(
        alice
            .endpoint
            .admit(incomplete)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedRequirement {
            id: controls.clone()
        }
    );
    raw.supported.insert(controls);
    // Its build doesn't know the platforms bridges go to. It may join, and is named before a bridge is
    // attached that it would refuse (PRD §17.6, §23.4).
    let platforms = rtk_types::capabilities::BRIDGE_PLATFORMS.parse().unwrap();
    raw.supported.remove(&platforms);
    let without = async || {
        let without = alice.endpoint.members_without_platform(space, "slack");
        without.await.unwrap()
    };
    assert!(without().await.is_empty());
    let pending = alice
        .endpoint
        .admit(raw.offer(&pki, invitation))
        .await
        .unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    raw.join(&pki, &alice.endpoint.welcome(pending).await.unwrap());
    assert_eq!(
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .len(),
        2
    );
    assert_eq!(without().await, [raw.principal].into());
    client.close().await;
}

#[test]
fn a_second_device_needs_the_same_controls_in_note_to_self() {
    let owner = rtk_types::PrincipalId::from_bytes([1; 16]);
    let (mut policy, _) = SpaceKind::Solo.initial_group(owner, true).unwrap();
    let id = "space.controls/2".parse().unwrap();
    SpaceKind::Solo.verify_membership(owner, &policy).unwrap();
    assert!(policy.required.remove(&id));
    assert_eq!(
        SpaceKind::Solo
            .verify_membership(owner, &policy)
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedRequirement { id }
    );
}
