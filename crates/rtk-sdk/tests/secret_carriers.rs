//! Who carries a gift out of its space, and for how long (PRD §7.11 S1 carry, "Revoke and burn"):
//! carriers that go, lose their right or are the giver, a giver that lost its records, and what
//! the giver's regular word costs.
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
#[path = "common/damage.rs"]
mod damage;
#[path = "common/gifts.rs"]
mod gifts;
#[path = "common/mod.rs"]
mod sdk;
use deployment::Deployment;
use rtk_proto::{
    ControlPayload, Payload, PrincipalKind, SecretEnvelope, SecretPayload, SecretProof, Signed,
};
use rtk_sdk::{AuthorityRules, BrokerClient, SecretEnd, SecretGift, SecretStanding};
use rtk_types::{DurationMs, HasOutcome, KeyCustody, MessageRef, Outcome, SpaceId, Timestamp};
use sdk::{self as common, Member, WAIT, eventually, introduce};

/// Give `to` the right, or take it, and wait until `to` knows.
async fn right(by: (&Member, &BrokerClient), space: SpaceId, to: &Member, right: &str, give: bool) {
    let view = by.0.endpoint.authority_view(space, to.principal).await;
    let mut rights = view.unwrap().rights;
    let named = rtk_policy::Right::new(right).unwrap();
    if give {
        rights.insert(named);
    } else {
        rights.remove(&named);
    }
    let rules = AuthorityRules {
        rights: Some(rights),
        ..Default::default()
    };
    let sent = by.0.endpoint.publish_authority(space, to.principal, rules);
    by.1.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
    eventually(&to.endpoint, || async {
        to.endpoint
            .secret_gate_state(space, right.into())
            .await
            .is_ok_and(|state| state.authority_allowed == give)
    })
    .await;
}

fn key(seed: u64) -> rtk_crypto::X25519Public {
    rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(seed)).public_key()
}

/// Held by a test with many gifts: two of them at once keep the disk so busy that waits run out.
static MANY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const DAY: DurationMs = DurationMs::from_days(1);

/// A gift of `creator` in `space` that only `user`, who is not there, can open.
async fn onward(
    creator: (&Member, &BrokerClient),
    space: SpaceId,
    user: &Member,
    nonce: u16,
) -> MessageRef {
    let payload = outside(creator.0, space, user, nonce, 1, DAY).await;
    gifts::post(creator, space, payload).await
}

/// What the message of such a gift holds, which expires after `lasts`.
async fn outside(
    creator: &Member,
    space: SpaceId,
    user: &Member,
    nonce: u16,
    generation: u64,
    lasts: DurationMs,
) -> SecretPayload {
    let custodian = key(7204);
    let mut unique = [0; 32];
    unique[..2].copy_from_slice(&nonce.to_le_bytes());
    let authority = creator
        .endpoint
        .sign_onward_authority(
            unique,
            rtk_types::Generation(generation),
            space,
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
        creator.endpoint.now().saturating_add(lasts),
        Vec::new(),
    );
    SecretPayload {
        handle,
        envelopes: vec![SecretEnvelope {
            device: user.device,
            custodian_key: custodian,
            envelope: rtk_crypto::hpke_seal(&custodian, b"custody", b"", b"sealed value").unwrap(),
        }],
        policy: vec![7, 1, 0, 4],
        authority: Some(authority),
    }
}

/// Forward `source` into `space` and say which gift arrived there.
async fn forward(
    by: (&Member, &BrokerClient),
    source: MessageRef,
    space: SpaceId,
    user: &Member,
) -> (MessageRef, SecretGift) {
    let thread = by.0.endpoint.space_info(space).await.unwrap().main_thread;
    let (sent, _) =
        by.0.endpoint
            .forward_sealed_secret(source, space, thread)
            .await
            .unwrap();
    by.1.wait_accepted(sent, WAIT).await.unwrap();
    let message = by.0.endpoint.sent_ref(sent).await.unwrap();
    eventually(&user.endpoint, || async {
        user.endpoint.visible_message(message).await.is_ok()
    })
    .await;
    let received = user
        .endpoint
        .secret_for_custodian(message, key(7204))
        .await
        .unwrap();
    let payload = received.payload();
    let stated = &payload.authority.as_ref().unwrap().statement;
    let gift = SecretGift::new(stated, payload.handle.expiry()).unwrap();
    (message, gift)
}

async fn stands(user: &Member, gift: SecretGift) -> bool {
    matches!(
        gifts::standing(user, gift).await,
        SecretStanding::Stands { .. }
    )
}

/// A giver, members of its space who may carry, and somebody outside whom they all know.
struct Parties {
    world: Deployment,
    clock: sdk::OffClock,
    creator: Member,
    creators: std::sync::Arc<BrokerClient>,
    carriers: Vec<(Member, std::sync::Arc<BrokerClient>)>,
    user: Member,
    users: std::sync::Arc<BrokerClient>,
    source: SpaceId,
    delivery: SpaceId,
}

impl Parties {
    /// Of `carriers` members who may share in the source, the first `there` are in the space with
    /// the user, and the giver too where `maker` says so.
    async fn meet(carriers: u64, there: usize, maker: bool) -> Self {
        let clock = sdk::OffClock::default();
        let world = Deployment::start_on(std::sync::Arc::new(clock.clone())).await;
        let member = |seed| world.member(seed, PrincipalKind::Human, KeyCustody::PrincipalHeld);
        let creator = member(7201).await;
        let user = member(7203).await;
        introduce(&creator, &user).await;
        let creators = world.client(&creator).await;
        let users = world.client(&user).await;
        let mut others: Vec<(Member, _)> = Vec::new();
        for seed in 0..carriers {
            let one = member(7210 + seed).await;
            introduce(&creator, &one).await;
            introduce(&one, &user).await;
            for (other, _) in &others {
                introduce(&one, other).await;
            }
            let client = world.client(&one).await;
            others.push((one, client));
        }
        let all: Vec<_> = others
            .iter()
            .map(|(one, client)| (one, &**client))
            .collect();
        let source = world.team((&creator, &creators), &all).await;
        let mut meeting = all[..there].to_vec();
        if maker {
            meeting.push((&creator, &creators));
        }
        let delivery = world.team((&user, &users), &meeting).await;
        right(
            (&creator, &creators),
            source,
            &creator,
            "secret:create",
            true,
        )
        .await;
        right(
            (&creator, &creators),
            source,
            &creator,
            "secret:share",
            true,
        )
        .await;
        for (one, _) in &others {
            right((&creator, &creators), source, one, "secret:share", true).await;
        }
        Self {
            world,
            clock,
            creator,
            creators,
            carriers: others,
            user,
            users,
            source,
            delivery,
        }
    }
    fn maker(&self) -> (&Member, &BrokerClient) {
        (&self.creator, &self.creators)
    }
    fn user(&self) -> (&Member, &BrokerClient) {
        (&self.user, &self.users)
    }
    fn carrier(&self, index: usize) -> (&Member, &BrokerClient) {
        (&self.carriers[index].0, &self.carriers[index].1)
    }
    async fn give(&self, nonce: u16) -> MessageRef {
        let root = onward(self.maker(), self.source, &self.user, nonce).await;
        for index in 0..self.carriers.len() {
            gifts::read(self.carrier(index), &self.creator, self.source).await;
        }
        root
    }
    /// Many gifts at once, each from its nonce and for its time.
    async fn give_all(&self, gifts: impl Iterator<Item = (u16, DurationMs)>) -> Vec<MessageRef> {
        let source = self.creator.endpoint.space_info(self.source).await.unwrap();
        let mut posted = Vec::new();
        for (nonce, lasts) in gifts {
            let payload = outside(&self.creator, self.source, &self.user, nonce, 1, lasts).await;
            let secret = Payload::Secret(payload);
            let compose = rtk_sdk::Compose::new(self.source, source.main_thread, secret);
            posted.push(self.creator.endpoint.send(compose).await.unwrap());
        }
        let mut roots = Vec::new();
        for sent in posted {
            self.creators.wait_accepted(sent, WAIT).await.unwrap();
            roots.push(self.creator.endpoint.sent_ref(sent).await.unwrap());
        }
        gifts::vouched(self.maker()).await;
        for index in 0..self.carriers.len() {
            gifts::read(self.carrier(index), &self.creator, self.source).await;
        }
        roots
    }
    /// What the daemons of the giver, one carrier and the user do in a round.
    async fn round(&self, carrier: usize) {
        let carrier = self.carrier(carrier);
        gifts::read(carrier, &self.creator, self.source).await;
        gifts::vouched(carrier).await;
        gifts::read(self.maker(), carrier.0, self.source).await;
        gifts::vouched(self.maker()).await;
        gifts::read(carrier, &self.creator, self.source).await;
        gifts::vouched(carrier).await;
        gifts::read(self.user(), carrier.0, self.delivery).await;
    }
    /// Rounds until `gift` stands for the user.
    async fn confirmed(&self, carrier: usize, gift: SecretGift) {
        let deadline = std::time::Instant::now() + WAIT;
        while !stands(&self.user, gift).await {
            let now = gifts::standing(&self.user, gift).await;
            assert!(std::time::Instant::now() < deadline, "the gift is {now:?}");
            self.round(carrier).await;
        }
    }
    /// How many `secret` messages reached the user.
    async fn secrets_arrived(&self) -> usize {
        let history = self.user.endpoint.history(self.delivery).await.unwrap();
        history
            .iter()
            .filter(|entry| entry.kind == rtk_types::Kind::Secret)
            .count()
    }
    /// The date of the giver's last word that reached the user.
    async fn as_of(&self, gift: SecretGift) -> Timestamp {
        let proof = self.user.endpoint.carried_proof(gift).await.unwrap();
        proof.statement.as_of
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gift_pauses_without_its_carrier_until_another_one_carries_it() {
    let p = Parties::meet(2, 2, false).await;
    let root = p.give(71).await;
    let (_, gift) = forward(p.carrier(0), root, p.delivery, &p.user).await;
    p.confirmed(0, gift).await;

    let gone = p.carrier(0).0.device;
    p.world.remove(p.user(), p.delivery, gone).await;
    // Its last word counts as long as it would have, and no longer. Nothing ends.
    p.clock
        .advance(rtk_types::defaults::REVOCATION_FEED_FRESHNESS);
    p.clock.advance(DurationMs::from_secs(1));
    p.users.refresh_authority().await.unwrap();
    assert_eq!(
        gifts::standing(&p.user, gift).await,
        SecretStanding::Unknown
    );
    let second = p.carrier(1);
    eventually(&second.0.endpoint, || async {
        let space = second.0.endpoint.space_info(p.delivery).await.unwrap();
        space.devices.len() == 2
    })
    .await;
    gifts::vouched(p.maker()).await;
    gifts::read(second, &p.creator, p.source).await;
    let (_, again) = forward(second, root, p.delivery, &p.user).await;
    assert_eq!(again, gift);
    p.confirmed(1, gift).await;

    // The end comes through whoever carries it now.
    p.creators
        .revoke_secret(p.source, handle(&p, root).await, None)
        .await
        .unwrap();
    p.round(1).await;
    assert_eq!(
        gifts::standing(&p.user, gift).await,
        SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    );
}

/// Every carrier left the giver's space. The end still reaches the recipient, from the giver itself
/// in their direct conversation, and only there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_reaches_the_recipient_without_a_carrier() {
    let p = Parties::meet(1, 1, false).await;
    let direct = p
        .creator
        .endpoint
        .create_space(
            p.world.pki.template(rtk_policy::SpaceTemplate::Direct),
            rtk_sdk::SpaceKind::Direct {
                peer: p.user.principal,
            },
        )
        .await
        .unwrap();
    p.world.join(&p.creator, &p.creators, &p.user, direct).await;
    let root = p.give(96).await;
    let (_, gift) = forward(p.carrier(0), root, p.delivery, &p.user).await;
    p.confirmed(0, gift).await;
    p.world
        .remove(p.maker(), p.source, p.carrier(0).0.device)
        .await;
    p.creator
        .endpoint
        .withdraw_secret(p.source, handle(&p, root).await, None)
        .await
        .unwrap();
    // The carrier does nothing from here on.
    eventually(&p.user.endpoint, || async {
        gifts::standing(&p.user, gift).await
            == SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    })
    .await;
    let mut there = Vec::new();
    for entry in p.creator.endpoint.history(direct).await.unwrap() {
        if entry.kind == rtk_types::Kind::Control {
            there.extend(said(&p.creator, entry.message).await);
        }
    }
    assert_eq!(there, [(gift.handle, true)]);
}

/// The handle of the giver's own message `root`.
async fn handle(p: &Parties, root: MessageRef) -> rtk_types::SecretHandleId {
    let payload = p.creator.endpoint.sealed_secret(root).await.unwrap();
    payload.handle.id()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_custodian_key_reaches_a_giver_who_carried_the_gift_themselves() {
    let p = Parties::meet(1, 0, true).await;
    let root = p.give(72).await;
    let (message, gift) = forward(p.maker(), root, p.delivery, &p.user).await;
    gifts::read(p.user(), &p.creator, p.delivery).await;
    eventually(&p.user.endpoint, || stands(&p.user, gift)).await;
    let next = key(7206);
    p.user
        .endpoint
        .request_secret_delivery(message, next)
        .await
        .unwrap();
    eventually(&p.creator.endpoint, || async {
        let asked = p.creator.endpoint.secret_delivery_requests().await;
        !asked.unwrap().is_empty()
    })
    .await;
    let mut asked = p.creator.endpoint.secret_delivery_requests().await.unwrap();
    let envelope = SecretEnvelope {
        device: p.user.device,
        custodian_key: next,
        envelope: rtk_crypto::hpke_seal(&next, b"custody", b"", b"sealed value").unwrap(),
    };
    // Only for the key that was asked for.
    let mut foreign = envelope.clone();
    foreign.custodian_key = key(7207);
    let refused = p
        .creator
        .endpoint
        .answer_secret_delivery(asked[0].clone(), Some(foreign))
        .await;
    assert!(refused.is_err());
    p.creator
        .endpoint
        .answer_secret_delivery(asked.remove(0), Some(envelope.clone()))
        .await
        .unwrap();
    eventually(&p.user.endpoint, || async {
        let read = p.user.endpoint.secret_for_custodian(message, next).await;
        read.is_ok_and(|read| read.payload().envelopes == [envelope.clone()])
    })
    .await;
    let delivered = async |device| {
        p.creator
            .endpoint
            .confirmed_deliveries(p.user.principal, Some(device))
            .await
            .unwrap()
    };
    assert!(!delivered(p.user.device).await.contains(&gift.handle));
    // The receipt takes the same way, so the giver can let go of its own copy.
    p.user
        .endpoint
        .acknowledge_secret_delivery(message)
        .await
        .unwrap();
    eventually(&p.creator.endpoint, || async {
        let asked = p.creator.endpoint.secret_delivery_requests().await.unwrap();
        asked.iter().any(|request| request.receipt.is_some())
    })
    .await;
    let receipt = p
        .creator
        .endpoint
        .secret_delivery_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|request| request.receipt.is_some())
        .unwrap();
    p.creator
        .endpoint
        .forget_secret_delivery(receipt.id)
        .await
        .unwrap();
    assert!(delivered(p.user.device).await.contains(&gift.handle));
    assert!(!delivered(p.creator.device).await.contains(&gift.handle));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carrier_without_the_right_gets_no_renewal_but_still_brings_the_end() {
    let p = Parties::meet(1, 1, false).await;
    let root = p.give(73).await;
    let (_, gift) = forward(p.carrier(0), root, p.delivery, &p.user).await;
    p.confirmed(0, gift).await;
    let (carrier, _) = p.carrier(0);
    right(p.maker(), p.source, carrier, "secret:share", false).await;
    let last = p.as_of(gift).await;
    // It asks again when the word runs low, and once more. The giver answers neither.
    for _ in 0..2 {
        p.clock.advance(DurationMs::from_mins(3));
        gifts::read(p.carrier(0), &p.creator, p.source).await;
        assert!(gifts::vouched(p.carrier(0)).await > 0, "it did not ask");
        p.round(0).await;
        assert_eq!(p.as_of(gift).await, last);
    }
    assert_eq!(
        gifts::standing(&p.user, gift).await,
        SecretStanding::Unknown
    );
    p.creators
        .revoke_secret(p.source, handle(&p, root).await, None)
        .await
        .unwrap();
    p.round(0).await;
    assert_eq!(
        gifts::standing(&p.user, gift).await,
        SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_giver_that_forgot_who_carries_goes_on_by_itself() {
    let p = Parties::meet(1, 1, false).await;
    let root = p.give(74).await;
    let (_, gift) = forward(p.carrier(0), root, p.delivery, &p.user).await;
    p.confirmed(0, gift).await;
    p.creator.endpoint.forget_carriers().await.unwrap();
    let before = p.as_of(gift).await;
    p.clock.advance(DurationMs::from_mins(3));
    p.round(0).await;
    assert!(p.as_of(gift).await > before);
    assert!(stands(&p.user, gift).await);
}

/// The makers' words that `by` is sending as `word`: of which secret, and whether it is over.
#[derive(serde::Serialize, serde::Deserialize)]
enum Word {
    Proofs(Vec<Signed<SecretProof>>),
}
async fn proofs(
    by: (&Member, &BrokerClient),
    word: rtk_sdk::OutboxId,
) -> Vec<(rtk_types::SecretHandleId, bool)> {
    by.1.wait_accepted(word, WAIT).await.unwrap();
    said(by.0, by.0.endpoint.sent_ref(word).await.unwrap()).await
}
async fn said(by: &Member, message: MessageRef) -> Vec<(rtk_types::SecretHandleId, bool)> {
    let body = by.endpoint.body(message).await.unwrap().payload;
    let Payload::Control(ControlPayload::Domain { body, .. }) = body else {
        return Vec::new();
    };
    let Ok(Word::Proofs(proofs)) = rtk_codec::from_slice(&body) else {
        return Vec::new();
    };
    proofs
        .into_iter()
        .map(|proof| (proof.statement.gift.handle, proof.statement.end.is_some()))
        .collect()
}

/// Two gifts are carried, and the giver's next word on both is due.
async fn two_due(nonce: u16) -> (Parties, [(MessageRef, SecretGift); 2]) {
    let (p, given) = two_carried(nonce).await;
    p.clock.advance(DurationMs::from_mins(3));
    (p, given)
}
async fn two_carried(nonce: u16) -> (Parties, [(MessageRef, SecretGift); 2]) {
    let p = Parties::meet(1, 1, false).await;
    let mut given = Vec::new();
    for nonce in [nonce, nonce + 1] {
        let root = p.give(nonce).await;
        let (_, gift) = forward(p.carrier(0), root, p.delivery, &p.user).await;
        p.confirmed(0, gift).await;
        given.push((root, gift));
    }
    (p, given.try_into().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_goes_before_a_due_renewal_and_apart_from_it() {
    let (p, [(burned, first), (_, second)]) = two_due(75).await;
    gifts::burn(p.maker(), burned).await;
    p.creators.refresh_authority().await.unwrap();
    let words = p.creator.endpoint.vouch_for_secrets().await.unwrap();
    assert_eq!(proofs(p.maker(), words[0]).await, [(first.handle, true)]);
    assert_eq!(proofs(p.maker(), words[1]).await, [(second.handle, false)]);
}

/// Forwarding a gift of one's own says what is due as well, in the same order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_goes_before_the_renewal_that_a_forward_of_the_giver_brings() {
    let p = Parties::meet(1, 1, true).await;
    let mut given = Vec::new();
    for nonce in [83, 84] {
        let root = p.give(nonce).await;
        let (_, gift) = forward(p.carrier(0), root, p.delivery, &p.user).await;
        p.confirmed(0, gift).await;
        given.push((root, gift));
    }
    let third = p.give(85).await;
    p.clock.advance(DurationMs::from_mins(3));
    gifts::burn(p.maker(), given[0].0).await;
    p.creators.refresh_use_authority().await.unwrap();
    let before = p.creator.endpoint.space_info(p.source).await.unwrap();
    forward(p.maker(), third, p.delivery, &p.user).await;
    let words = || async {
        let mut entries = p.creator.endpoint.history(p.source).await.unwrap();
        entries.retain(|entry| {
            entry.kind == rtk_types::Kind::Control
                && entry.sender == p.creator.principal
                && entry.message.seq > before.cursor
        });
        entries.sort_by_key(|entry| entry.message.seq);
        let mut words = Vec::new();
        for entry in entries {
            words.push(said(&p.creator, entry.message).await);
        }
        words.retain(|word| !word.is_empty());
        words
    };
    eventually(&p.creator.endpoint, || async { words().await.len() >= 2 }).await;
    assert_eq!(
        words().await,
        [
            vec![(given[0].1.handle, true)],
            vec![(given[1].1.handle, false)]
        ]
    );
}

/// The maker's word that a gift is over reached the carrier before anything else that says so. It
/// forwards the gift no more, whether or not it carries another one of that maker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gift_that_is_over_by_its_makers_word_is_not_forwarded() {
    let (p, given) = two_due(86).await;
    let (carrier, client) = p.carrier(0);
    let thread = carrier.endpoint.space_info(p.delivery).await.unwrap();
    for (root, gift) in given {
        p.round(0).await;
        let before = carrier.endpoint.space_info(p.source).await.unwrap().cursor;
        p.world.held.send_replace(deployment::Held {
            spaces: vec![p.source],
            after_control: Some(p.creator.device),
            ..Default::default()
        });
        p.creator
            .endpoint
            .withdraw_secret(p.source, gift.handle, None)
            .await
            .unwrap();
        eventually(&carrier.endpoint, || async {
            carrier.endpoint.space_info(p.source).await.unwrap().cursor > before
        })
        .await;
        // By all that is said in the space itself, it still stands for the carrier.
        assert!(stands(carrier, gift).await);
        let refused = carrier
            .endpoint
            .forward_sealed_secret(root, p.delivery, thread.main_thread)
            .await
            .unwrap_err();
        assert_eq!(refused.outcome(), Outcome::SecretUseDenied { reason: None });
        // The recipient is absent here. A known end must win even over that refusal.
        let here = carrier.endpoint.space_info(p.source).await.unwrap();
        let local = carrier
            .endpoint
            .forward_sealed_secret(root, p.source, here.main_thread)
            .await;
        #[cfg(feature = "secret-driver")]
        {
            let policy = carrier.endpoint.forward_policy(root).await;
            assert_eq!(
                (
                    policy.err().map(|e| e.outcome()),
                    local.as_ref().err().map(|e| e.outcome())
                ),
                (Some(refused.outcome()), Some(refused.outcome()))
            );
        }
        assert_eq!(local.unwrap_err().outcome(), refused.outcome());
        p.world.held.send_replace(deployment::Held::default());
        gifts::vouched((carrier, client)).await;
        gifts::read(p.user(), carrier, p.delivery).await;
        assert_eq!(p.secrets_arrived().await, 2);
    }
}

/// The carrier of one gift gives another one in the space it carried the first into, and has both
/// to say there: that the first is over, and that its own stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carried_end_goes_before_a_renewal_of_the_carriers_own_gift() {
    let p = Parties::meet(1, 1, false).await;
    let root = p.give(81).await;
    let (_, carried) = forward(p.carrier(0), root, p.delivery, &p.user).await;
    p.confirmed(0, carried).await;
    let (carrier, client) = p.carrier(0);
    for (who, named) in [
        (carrier, "secret:create"),
        (carrier, "secret:share"),
        (&p.user, "secret:share"),
    ] {
        right(p.user(), p.delivery, who, named, true).await;
    }
    let third = p.world.team(p.user(), &[p.maker()]).await;
    let root = onward((carrier, client), p.delivery, &p.creator, 82).await;
    gifts::read(p.user(), carrier, p.delivery).await;
    let (_, own) = forward(p.user(), root, third, &p.creator).await;
    let deadline = std::time::Instant::now() + WAIT;
    while !stands(&p.creator, own).await {
        assert!(std::time::Instant::now() < deadline, "it is not confirmed");
        gifts::read((carrier, client), &p.user, p.delivery).await;
        gifts::vouched((carrier, client)).await;
        gifts::read(p.user(), carrier, p.delivery).await;
        gifts::vouched(p.user()).await;
        gifts::read(p.maker(), &p.user, third).await;
    }

    p.clock.advance(DurationMs::from_mins(3));
    p.creator
        .endpoint
        .withdraw_secret(p.source, carried.handle, None)
        .await
        .unwrap();
    gifts::vouched(p.maker()).await;
    gifts::read((carrier, client), &p.creator, p.source).await;
    client.refresh_use_authority().await.unwrap();
    let mut there = Vec::new();
    for word in carrier.endpoint.vouch_for_secrets().await.unwrap() {
        let said = proofs((carrier, client), word).await;
        let message = carrier.endpoint.sent_ref(word).await.unwrap();
        if message.space == p.delivery && !said.is_empty() {
            there.push((message.seq, said));
        }
    }
    there.sort_by_key(|(seq, _)| *seq);
    let said: Vec<_> = there.into_iter().map(|(_, said)| said).collect();
    assert_eq!(
        said,
        [vec![(carried.handle, true)], vec![(own.handle, false)]]
    );
}

/// One device keeps up 256 gifts of a giver. It refuses one more before anything leaves it, and
/// takes another after an end and then again after an expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carrier_without_a_place_refuses_until_one_comes_free() {
    let _alone = MANY.lock().await;
    let p = Parties::meet(1, 1, false).await;
    let (carrier, client) = p.carrier(0);
    let soon = DurationMs::from_mins(30);
    let all = (0..258).map(|nonce| (nonce, if nonce == 0 { soon } else { DAY }));
    let mut roots = p.give_all(all).await;

    let last = roots.pop().unwrap();
    let next = roots.pop().unwrap();
    let revoked = handle(&p, roots[1]).await;
    let there = carrier.endpoint.space_info(p.delivery).await.unwrap();
    let mut forwarded = Vec::new();
    for root in roots {
        let sent = carrier
            .endpoint
            .forward_sealed_secret(root, p.delivery, there.main_thread);
        forwarded.push(sent.await.unwrap().0);
    }
    for sent in forwarded {
        client.wait_accepted(sent, WAIT).await.unwrap();
    }
    let refused = carrier
        .endpoint
        .forward_sealed_secret(last, p.delivery, there.main_thread)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Overloaded);
    p.round(0).await;
    assert_eq!(p.secrets_arrived().await, 256, "one was refused");

    p.creator
        .endpoint
        .withdraw_secret(p.source, revoked, None)
        .await
        .unwrap();
    p.round(0).await;
    let (_, gift) = forward((carrier, client), next, p.delivery, &p.user).await;
    p.confirmed(0, gift).await;
    assert_eq!(p.secrets_arrived().await, 257);
    let full = carrier
        .endpoint
        .forward_sealed_secret(last, p.delivery, there.main_thread)
        .await;
    assert_eq!(full.unwrap_err().outcome(), Outcome::Overloaded);

    p.clock.advance(DurationMs::from_mins(31));
    p.round(0).await;
    let (_, gift) = forward((carrier, client), last, p.delivery, &p.user).await;
    p.confirmed(0, gift).await;
    assert_eq!(p.secrets_arrived().await, 258);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_goes_out_while_a_renewal_waits_for_the_giver_to_read() {
    let (p, [(_, first), (_, second)]) = two_due(77).await;
    assert!(p.creator.endpoint.vouching_waits().await.unwrap());
    let before = p.as_of(second).await;
    p.creator
        .endpoint
        .withdraw_secret(p.source, first.handle, None)
        .await
        .unwrap();
    // From here on the giver does nothing: the end is on its way already.
    let carrier = p.carrier(0);
    eventually(&p.user.endpoint, || async {
        carrier.0.endpoint.vouch_for_secrets().await.unwrap();
        gifts::standing(&p.user, first).await
            == SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    })
    .await;
    assert_eq!(p.as_of(second).await, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_last_proof_does_not_hold_back_another_end() {
    let (p, [(_, first), (_, second)]) = two_carried(90).await;
    let third = p.give(95).await;
    p.clock.advance(DurationMs::from_mins(3));
    let carrier = p.carrier(0);
    let subject = p
        .user
        .endpoint
        .carried_proof(first)
        .await
        .unwrap()
        .statement
        .subject;
    let damaged = damage::DamagedBody::record_changed(
        carrier.0,
        "secret-proof-last",
        subject.to_vec(),
        |bytes| *bytes = vec![0xff, 0xff],
    );
    // Nobody can say either whether a place is free, so no other gift goes out meanwhile.
    let there = carrier.0.endpoint.space_info(p.delivery).await.unwrap();
    let another = carrier
        .0
        .endpoint
        .forward_sealed_secret(third, p.delivery, there.main_thread);
    another.await.unwrap_err();
    p.creator
        .endpoint
        .withdraw_secret(p.source, second.handle, None)
        .await
        .unwrap();
    eventually(&p.user.endpoint, || async {
        carrier.0.endpoint.vouch_for_secrets().await.unwrap();
        gifts::standing(&p.user, second).await
            == SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    })
    .await;
    damaged.lift();
    p.confirmed(0, first).await;
    let (_, third) = forward(carrier, third, p.delivery, &p.user).await;
    p.confirmed(0, third).await;
}

/// What the giver cannot read about one carrier keeps nothing from the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_carrier_does_not_hold_back_the_word_to_another() {
    let p = Parties::meet(2, 2, false).await;
    let (_, lost) = forward(p.carrier(0), p.give(86).await, p.delivery, &p.user).await;
    p.confirmed(0, lost).await;
    let mut kept = Vec::new();
    for nonce in [87, 88] {
        let (_, gift) = forward(p.carrier(1), p.give(nonce).await, p.delivery, &p.user).await;
        p.confirmed(1, gift).await;
        kept.push(gift);
    }
    let row = [
        p.source.as_bytes(),
        p.carrier(0).0.device.as_bytes().as_slice(),
    ]
    .concat();
    let damaged =
        damage::DamagedBody::record_changed(&p.creator, "secret-proof-carrier", row, |bytes| {
            *bytes = vec![0xff, 0xff]
        });
    let before = p.as_of(kept[1]).await;
    p.creator
        .endpoint
        .withdraw_secret(p.source, kept[0].handle, None)
        .await
        .unwrap();
    p.clock.advance(DurationMs::from_mins(3));
    eventually(&p.user.endpoint, || async {
        p.round(1).await;
        gifts::standing(&p.user, kept[0]).await
            == SecretStanding::Ended(SecretEnd::Revoked { burned: false })
            && p.as_of(kept[1]).await > before
    })
    .await;
    damaged.lift();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_end_passes_a_pending_membership_confirmation() {
    let (p, [(_, first), (_, second)]) = two_carried(92).await;
    let (carrier, client) = p.carrier(0);
    let before = p.as_of(second).await;
    p.world
        .join(&p.user, &p.users, &p.creator, p.delivery)
        .await;
    eventually(&carrier.endpoint, || async {
        carrier
            .endpoint
            .membership_changes(p.delivery)
            .await
            .unwrap()
            .proposal
            .is_some()
    })
    .await;
    p.clock.advance(DurationMs::from_mins(3));

    // Queue the renewals first, then end one of the two gifts.
    gifts::vouched(p.maker()).await;
    gifts::read((carrier, client), &p.creator, p.source).await;
    let renewals = carrier.endpoint.vouch_for_secrets().await.unwrap();
    assert_eq!(renewals.len(), 1, "both go to the same recipient");
    p.creator
        .endpoint
        .withdraw_secret(p.source, first.handle, None)
        .await
        .unwrap();
    eventually(&p.user.endpoint, || async {
        carrier.endpoint.vouch_for_secrets().await.unwrap();
        gifts::standing(&p.user, first).await
            == SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    })
    .await;
    assert_eq!(p.as_of(second).await, before);
    sdk::confirm_growth(carrier, p.delivery).await;
    for id in renewals {
        let said = proofs((carrier, client), id).await;
        assert_eq!(said.len(), 2);
        assert!(said.iter().all(|(_, over)| !over));
    }
    eventually(&p.user.endpoint, || async {
        p.as_of(second).await > before
    })
    .await;
    assert!(!stands(&p.user, first).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_generation_arrives_after_the_first_one_ended() {
    let p = Parties::meet(1, 1, false).await;
    let root = p.give(94).await;
    let (_, first) = forward(p.carrier(0), root, p.delivery, &p.user).await;
    p.confirmed(0, first).await;
    p.creators
        .revoke_secret(p.source, first.handle, Some(first.generation))
        .await
        .unwrap();
    p.round(0).await;
    assert_eq!(
        gifts::standing(&p.user, first).await,
        SecretStanding::Ended(SecretEnd::Replaced)
    );

    let payload = outside(&p.creator, p.source, &p.user, 94, 2, DAY).await;
    let next = gifts::post(p.maker(), p.source, payload).await;
    gifts::read(p.carrier(0), &p.creator, p.source).await;
    let (_, second) = forward(p.carrier(0), next, p.delivery, &p.user).await;
    assert_eq!(second.handle, first.handle);
    assert_eq!(second.generation, rtk_types::Generation(2));
    p.confirmed(0, second).await;
    assert!(!stands(&p.user, first).await);
}

/// What this device cannot read about one gift keeps back neither the end of another nor the word
/// on the rest, and nothing about that gift is forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gift_that_cannot_be_judged_holds_back_no_end() {
    let (p, [(root, first), (_, second)]) = two_due(79).await;
    let damaged = damage::DamagedBody::record_changed(
        &p.creator,
        "copy",
        damage::DamagedBody::message_key(root),
        |bytes| *bytes = vec![0xff, 0xff],
    );
    p.creator
        .endpoint
        .withdraw_secret(p.source, second.handle, None)
        .await
        .unwrap();
    p.creator.endpoint.vouch_for_secrets().await.unwrap();
    let carrier = p.carrier(0);
    eventually(&p.user.endpoint, || async {
        carrier.0.endpoint.vouch_for_secrets().await.unwrap();
        gifts::standing(&p.user, second).await
            == SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    })
    .await;
    damaged.lift();
    p.confirmed(0, first).await;
}

/// A round costs what is really carried: the giver's words go to the one device that carries, and
/// one message holds all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewals_grow_with_what_is_carried_and_not_with_who_could() {
    let _alone = MANY.lock().await;
    let p = Parties::meet(9, 1, false).await;
    let roots = p.give_all((100..120).map(|nonce| (nonce, DAY))).await;
    // Twenty gifts could be carried by nine members. Nobody does, so nothing is due.
    p.clock.advance(DurationMs::from_mins(3));
    assert_eq!(gifts::vouched(p.maker()).await, 0);
    // All that took a while, and nobody acts on what they read too long ago.
    gifts::read(p.carrier(0), &p.creator, p.source).await;
    gifts::read(p.user(), &p.carriers[0].0, p.delivery).await;
    let mut carried = Vec::new();
    for root in roots {
        carried.push(forward(p.carrier(0), root, p.delivery, &p.user).await.1);
    }
    for gift in &carried {
        p.confirmed(0, *gift).await;
    }
    p.clock.advance(DurationMs::from_mins(2));
    p.clock.advance(DurationMs::from_secs(1));
    p.creators.refresh_use_authority().await.unwrap();
    let words = p.creator.endpoint.vouch_for_secrets().await.unwrap();
    assert_eq!(words.len(), 1);
    p.creators.wait_accepted(words[0], WAIT).await.unwrap();
    let word = p.creator.endpoint.sent_ref(words[0]).await.unwrap();
    // Somebody who could carry and does not gets only its header.
    let idle = p.carrier(8);
    gifts::read(idle, &p.creator, p.source).await;
    assert!(idle.0.endpoint.visible_message(word).await.is_err());
    // The carrier passes them on in one message as well.
    let carrier = p.carrier(0);
    gifts::read(carrier, &p.creator, p.source).await;
    let mut passed = Vec::new();
    for word in carrier.0.endpoint.vouch_for_secrets().await.unwrap() {
        let said = proofs(carrier, word).await;
        if !said.is_empty() {
            passed.push(said.len());
        }
    }
    assert_eq!(passed, [20]);
    p.round(0).await;
    for gift in &carried {
        assert!(stands(&p.user, *gift).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_notice_does_not_silence_another_makers_notice() {
    let p = Parties::meet(2, 1, false).await;
    let carrier = p.carrier(0);
    let other = p.carrier(1);
    right(p.maker(), p.source, other.0, "secret:create", true).await;
    let (_, first) = forward(carrier, p.give(140).await, p.delivery, &p.user).await;
    p.confirmed(0, first).await;
    let root = onward(other, p.source, &p.user, 141).await;
    gifts::read(carrier, other.0, p.source).await;
    forward(carrier, root, p.delivery, &p.user).await;
    gifts::read(other, carrier.0, p.source).await;
    let key = [p.source.as_bytes(), p.creator.device.as_bytes().as_slice()].concat();
    let damaged =
        damage::DamagedBody::record_changed(carrier.0, "secret-proof-told", key, |bytes| {
            *bytes = vec![0xff]
        });
    p.clock.advance(DurationMs::from_mins(3));
    gifts::read(carrier, other.0, p.source).await;
    let sent = carrier.0.endpoint.vouch_for_secrets().await.unwrap();
    assert_eq!(sent.len(), 1, "notice to the second maker");
    carrier.1.wait_accepted(sent[0], WAIT).await.unwrap();
    let notice = carrier.0.endpoint.sent_ref(sent[0]).await.unwrap();
    gifts::read(other, carrier.0, p.source).await;
    other.0.endpoint.body(notice).await.unwrap();
    damaged.lift();
    assert_eq!(gifts::vouched(carrier).await, 1, "the delayed notice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_proof_waits_alone_and_retries_without_the_maker() {
    let (p, [(_, a), (_, b)]) = two_due(142).await;
    let mut gifts = Vec::new();
    for gift in [a, b] {
        let proof = p.user.endpoint.carried_proof(gift).await.unwrap();
        gifts.push((proof.statement.subject, gift, proof.statement.as_of));
    }
    gifts.sort_by_key(|entry| entry.0);
    let (subject, first, old_first) = gifts[0];
    let (_, second, old_second) = gifts[1];
    let carrier = p.carrier(0);
    let damaged = damage::DamagedBody::record_changed(
        carrier.0,
        "secret-proof-last",
        subject.to_vec(),
        |bytes| *bytes = vec![0xff],
    );
    p.creators.refresh_use_authority().await.unwrap();
    let words = p.creator.endpoint.vouch_for_secrets().await.unwrap();
    assert_eq!(
        proofs(p.maker(), words[0]).await,
        [(first.handle, false), (second.handle, false)]
    );
    gifts::read(carrier, &p.creator, p.source).await;
    gifts::vouched(carrier).await;
    gifts::read(p.user(), carrier.0, p.delivery).await;
    assert!(
        p.as_of(second).await > old_second,
        "second proof in the batch"
    );
    assert_eq!(p.as_of(first).await, old_first);
    damaged.lift();
    gifts::vouched(carrier).await;
    gifts::read(p.user(), carrier.0, p.delivery).await;
    assert!(p.as_of(first).await > old_first, "retry of the first proof");
}

/// PC-40 and PC-60: a secret leaves its space only as the gift it is ([`forward`]). Neither a fork
/// nor a link takes its message, and both take an ordinary one of the same author.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_copy_is_made_of_a_secret() {
    let p = Parties::meet(1, 0, false).await;
    let secret = p.give(7300).await;
    let endpoint = &p.creator.endpoint;
    let thread = endpoint.space_info(p.source).await.unwrap().main_thread;
    let text = rtk_proto::TextPayload {
        text: "may be copied".into(),
        supersedes: None,
    };
    let mut compose = rtk_sdk::Compose::new(p.source, thread, Payload::Text(text));
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    compose.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let sent = endpoint.send(compose).await.unwrap();
    p.creators.wait_accepted(sent, WAIT).await.unwrap();
    let text = endpoint.sent_ref(sent).await.unwrap();
    let allowed = endpoint
        .publish_derivative_consent(p.source, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    let seq = p.creators.wait_accepted(allowed, WAIT).await.unwrap();
    eventually(endpoint, || async {
        endpoint.space_info(p.source).await.unwrap().cursor >= seq
    })
    .await;
    for (message, expected) in [(text, None), (secret, Some(Outcome::PolicyDenied))] {
        let link = rtk_sdk::links::LinkCreate {
            space: p.source,
            level: rtk_types::LinkLevel::L1,
            verb: rtk_links::LinkVerb::View,
            mode: rtk_links::RetrievalMode::Repeatable,
            messages: vec![message],
            expiry: endpoint.now().saturating_add(DurationMs::from_hours(2)),
            rights: Default::default(),
            paste: false,
            drop: None,
            shortener: None,
            join: None,
            enroll: None,
        };
        let origin = format!("https://127.0.0.1:{}", p.world.port);
        let linked = endpoint.prepare_link(link, origin, None).await;
        assert_eq!(linked.err().map(|error| error.outcome()), expected, "link");
        let forked = endpoint
            .fork_space(
                vec![message],
                p.world.pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::space_management::CreationOptions {
                    name: "copy".into(),
                    policy: None,
                    confidentiality: rtk_types::Confidentiality::Sealed,
                    discoverability: rtk_types::Discoverability::Private,
                    default_burn: None,
                    retention: None,
                    group: Default::default(),
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
                false,
            )
            .await;
        assert_eq!(forked.err().map(|error| error.outcome()), expected, "fork");
    }
}
