//! How a holder learns that a shared secret is over from a broker that keeps silent about it (PRD
//! §7.11 "Revoke and burn", §3.9, §18.5). The broker here signs, for as long as it is asked, that its
//! authority journal is complete and holds no end. Each test takes away more of what else it carries.
#[path = "common/damage.rs"]
mod damage;
#[path = "common/gifts.rs"]
mod gifts;
#[path = "common/mod.rs"]
mod sdk;
use gifts::{sealed, standing, vouched};
use rtk_broker::wire::Notice;
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, SecretEnd, SecretGift, SecretStanding, SpaceState};
use rtk_types::{DurationMs, RequestId, Seq, SpaceId, Timestamp};
use sdk::{
    self as common, Member, Pki, SqliteBroker, WAIT, confirm_growth, eventually, introduce, join,
};
use std::sync::Arc;

const REVOKED: SecretStanding = SecretStanding::Ended(SecretEnd::Revoked { burned: false });

struct World {
    pki: Pki,
    broker: SqliteBroker,
    clock: ManualClock,
}
impl World {
    fn start() -> Self {
        // Days pass in these tests, and OpenMLS compares a leaf's lifetime with the host's clock too.
        let past = DurationMs::from_days(10).as_millis();
        let start = Timestamp::from_millis(SystemClock.now().as_millis() - past);
        let clock = ManualClock::new(start);
        let pki = Pki::new(Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        broker.keep_silent_about_ends();
        Self { pki, broker, clock }
    }

    async fn client(&self, member: &Member) -> BrokerClient {
        let client = BrokerClient::start(member.endpoint.clone(), self.broker.connector());
        client.connected(WAIT).await.unwrap();
        client
    }

    /// A team space of `creator` with `others`, each of whom knows who is in it.
    async fn team(
        &self,
        creator: (&Member, &BrokerClient),
        others: &[(&Member, &BrokerClient)],
    ) -> SpaceId {
        let space = creator
            .0
            .endpoint
            .create_space(
                self.pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        for (other, _) in others {
            join(&self.pki, creator.0, creator.1, other, space).await;
        }
        for (member, _) in others.iter().chain([&creator]) {
            eventually(&member.endpoint, || async {
                let info = member.endpoint.space_info(space).await.unwrap();
                info.devices.len() == others.len() + 1
            })
            .await;
            confirm_growth(member, space).await;
        }
        space
    }

    /// `creator` gives `to` a secret, and it is in use there.
    async fn given(
        &self,
        creator: (&Member, &BrokerClient),
        space: SpaceId,
        nonce: u8,
        to: (&Member, &BrokerClient),
    ) -> SecretGift {
        let (payload, gift) = sealed(creator.0, space, nonce, 1, &[to.0]).await;
        gifts::post(creator, space, payload).await;
        read(to, cursor(creator.0, space).await, space).await;
        goes_on(to.0, gift).await;
        gift
    }

    /// The word `creator` gave last: it is the last of its messages.
    async fn last_word(&self, creator: &Member, space: SpaceId) -> Seq {
        let log = self.broker.log(space).await;
        let last = log
            .iter()
            .rev()
            .find(|item| item.header.statement.sender_device == creator.device)
            .unwrap();
        last.annotation.statement.seq
    }
}

async fn cursor(member: &Member, space: SpaceId) -> Seq {
    member.endpoint.space_info(space).await.unwrap().cursor
}
async fn stands(member: &Member, gift: SecretGift) -> bool {
    matches!(standing(member, gift).await, SecretStanding::Stands { .. })
}
/// `gift` stands for `member` once it has read what it was told of.
async fn goes_on(member: &Member, gift: SecretGift) {
    eventually(&member.endpoint, || stands(member, gift)).await;
}
/// `member` reads the log up to `head`, and then the feeds, whose answer is always fresh.
async fn read(member: (&Member, &BrokerClient), head: Seq, space: SpaceId) {
    eventually(&member.0.endpoint, || async {
        cursor(member.0, space).await >= head
    })
    .await;
    member.1.refresh_use_authority().await.unwrap();
}

/// SEC-7.11-SILENT-BROKER: the broker leaves the end out of the journal. The creator's own word in
/// the space ends the secret, and no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_left_out_of_the_journal_is_read_in_the_space() {
    let world = World::start();
    let creator = Member::enroll(&world.pki, 7401, PrincipalKind::Human).await;
    let agent = Member::enroll(&world.pki, 7402, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let (from, to) = ((&creator, &creators), (&agent, &agents));
    let space = world.team(from, &[to]).await;
    let over = world.given(from, space, 1, to).await;
    let kept = world.given(from, space, 2, to).await;

    creator
        .endpoint
        .withdraw_secret(space, over.handle, None)
        .await
        .unwrap();
    vouched(from).await;
    read(to, cursor(&creator, space).await, space).await;
    assert_eq!(standing(&agent, over).await, REVOKED);
    assert!(stands(&agent, kept).await, "the other one is still good");

    // A member who gave nothing says the same of somebody else's secret: nothing comes of it.
    agent
        .endpoint
        .withdraw_secret(space, kept.handle, None)
        .await
        .unwrap();
    assert_eq!(vouched(to).await, 0, "it has no word to give");
    assert!(stands(&agent, kept).await);
    for client in [creators, agents] {
        client.close().await;
    }
}

/// SEC-7.11-SILENT-BROKER, §8.6: the broker puts something else in the place of the word that ends
/// the secret. The creator's next message shows that, and the space stops, with every use in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_word_left_out_as_well_breaks_the_creators_chain() {
    let world = World::start();
    let creator = Member::enroll(&world.pki, 7411, PrincipalKind::Human).await;
    let agent = Member::enroll(&world.pki, 7412, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let from = (&creator, &creators);
    let space = world.team(from, &[(&agent, &agents)]).await;
    let gift = world.given(from, space, 1, (&agent, &agents)).await;

    agents.close().await;
    creator
        .endpoint
        .withdraw_secret(space, gift.handle, None)
        .await
        .unwrap();
    vouched(from).await;
    let word = world.last_word(&creator, space).await;
    let other = Notice::BudgetSettled {
        request: RequestId::from_bytes([1; 16]),
        ledger: "tokens".into(),
        settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
    };
    let other = world.broker.notice_at(space, word, other, None);
    world.broker.tell_instead(space, word, Some(other));
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let text = creator
        .endpoint
        .send_text(space, thread, "something else".into())
        .await
        .unwrap();
    creators.wait_accepted(text, WAIT).await.unwrap();

    let agents = world.client(&agent).await;
    eventually(&agent.endpoint, || async {
        let info = agent.endpoint.space_info(space).await.unwrap();
        info.state == SpaceState::Contradicted
    })
    .await;
    agents.refresh_use_authority().await.unwrap();
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);
    for client in [creators, agents] {
        client.close().await;
    }
}

/// SEC-7.11-SILENT-BROKER, §6.3: the broker sends the word that ends the secret as its header alone,
/// which leaves the creator's chain whole. The word before it counts no more, so uses wait; the
/// creator says the end again, and the secret is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_word_that_comes_without_its_content_takes_the_last_one_along() {
    let world = World::start();
    let creator = Member::enroll(&world.pki, 7451, PrincipalKind::Human).await;
    let agent = Member::enroll(&world.pki, 7452, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let from = (&creator, &creators);
    let space = world.team(from, &[(&agent, &agents)]).await;
    let gift = world.given(from, space, 1, (&agent, &agents)).await;

    agents.close().await;
    creator
        .endpoint
        .withdraw_secret(space, gift.handle, None)
        .await
        .unwrap();
    vouched(from).await;
    let word = world.last_word(&creator, space).await;
    world.broker.send_bare(space, word);
    let agents = world.client(&agent).await;
    read((&agent, &agents), word, space).await;
    let state = agent.endpoint.space_info(space).await.unwrap().state;
    assert_eq!(state, SpaceState::Active, "no link of the chain is missing");
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);

    agents.close().await;
    creators.close().await;
    world.clock.advance(DurationMs::from_hours(5));
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    assert_eq!(vouched((&creator, &creators)).await, 1, "said again");
    read((&agent, &agents), cursor(&creator, space).await, space).await;
    assert_eq!(standing(&agent, gift).await, REVOKED);
    for client in [creators, agents] {
        client.close().await;
    }
}

/// SEC-7.11-SILENT-BROKER: the broker shows nothing the creator's device sends any more. Its last
/// word runs out, and uses wait. While its words arrive the secret goes on, however old it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_creator_that_is_not_heard_any_more_lets_its_secrets_run_out() {
    let world = World::start();
    let creator = Member::enroll(&world.pki, 7421, PrincipalKind::Human).await;
    let agent = Member::enroll(&world.pki, 7422, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let space = world
        .team((&creator, &creators), &[(&agent, &agents)])
        .await;
    let gift = world
        .given((&creator, &creators), space, 1, (&agent, &agents))
        .await;
    assert_eq!(
        vouched((&creator, &creators)).await,
        0,
        "one word is enough for now"
    );

    // ---- Heard again after two days, it holds for more than three ----
    let two_days = DurationMs::from_days(2);
    agents.close().await;
    creators.close().await;
    world.clock.advance(two_days);
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    creators.refresh_use_authority().await.unwrap();
    assert_eq!(vouched((&creator, &creators)).await, 1);
    let head = cursor(&creator, space).await;
    read((&agent, &agents), head, space).await;
    agents.close().await;
    world.clock.advance(two_days);
    let agents = world.client(&agent).await;
    agents.refresh_use_authority().await.unwrap();
    goes_on(&agent, gift).await;

    // ---- Ended, and the broker says that the space's log ends before that ----
    agents.close().await;
    world.broker.end_record(space, Some(head));
    creators.close().await;
    let creators = world.client(&creator).await;
    creators.refresh_use_authority().await.unwrap();
    creator
        .endpoint
        .withdraw_secret(space, gift.handle, None)
        .await
        .unwrap();
    vouched((&creator, &creators)).await;
    let agents = world.client(&agent).await;
    agents.refresh_use_authority().await.unwrap();
    // Nothing it can see speaks against the secret yet.
    goes_on(&agent, gift).await;
    agents.close().await;
    world.clock.advance(two_days);
    let agents = world.client(&agent).await;
    agents.refresh_use_authority().await.unwrap();
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);

    // ---- Whatever the broker shows in the end, the secret does not come back ----
    agents.close().await;
    world.broker.end_record(space, None);
    let agents = world.client(&agent).await;
    read(
        (&agent, &agents),
        world.last_word(&creator, space).await,
        space,
    )
    .await;
    assert_eq!(standing(&agent, gift).await, REVOKED);
    for client in [creators, agents] {
        client.close().await;
    }
}

/// SEC-7.11-SILENT-BROKER: the maker's clock runs ten days ahead, and the broker dates its answers so
/// that it does not notice. Its words, held back, would look new for as long. They vouch for nothing,
/// and an end in one still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_word_dated_after_its_delivery_vouches_for_nothing() {
    let mut world = World::start();
    let fast = ManualClock::new(world.clock.now());
    let right = std::mem::replace(&mut world.pki.clock, Arc::new(fast.clone()));
    let creator = Member::enroll(&world.pki, 7441, PrincipalKind::Human).await;
    world.pki.clock = right;
    world.broker.flatter(creator.device, fast.clone());
    let agent = Member::enroll(&world.pki, 7442, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let space = world
        .team((&creator, &creators), &[(&agent, &agents)])
        .await;
    let gift = world
        .given((&creator, &creators), space, 1, (&agent, &agents))
        .await;

    agents.close().await;
    creators.close().await;
    fast.advance(DurationMs::from_days(14));
    world.clock.advance(DurationMs::from_days(4));
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    assert_eq!(vouched((&creator, &creators)).await, 1, "it gives its word");
    read((&agent, &agents), cursor(&creator, space).await, space).await;
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);

    creator
        .endpoint
        .withdraw_secret(space, gift.handle, None)
        .await
        .unwrap();
    vouched((&creator, &creators)).await;
    read((&agent, &agents), cursor(&creator, space).await, space).await;
    assert_eq!(standing(&agent, gift).await, REVOKED);
    for client in [creators, agents] {
        client.close().await;
    }
}

/// SEC-7.11-SILENT-BROKER: a person ends a secret on another device than the one that made it. That
/// device says so itself. The maker does not vouch for it any more, and its word would not count.
/// Somebody who came into the space unconfirmed holds up no such word (§4.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_from_another_device_of_the_creator_wins_over_the_makers_word() {
    let world = World::start();
    let owner = Member::enroll(&world.pki, 7435, PrincipalKind::Human).await;
    let mut creator = Member::enroll(&world.pki, 7431, PrincipalKind::Human).await;
    let phone = creator.link_device(&world.pki, 7432).await;
    let agent = Member::enroll(&world.pki, 7433, PrincipalKind::Agent).await;
    let late = Member::enroll(&world.pki, 7434, PrincipalKind::Agent).await;
    for (a, b) in [
        (&owner, &creator),
        (&owner, &phone),
        (&owner, &agent),
        (&owner, &late),
        (&creator, &agent),
        (&phone, &agent),
        (&creator, &late),
        (&phone, &late),
        (&agent, &late),
    ] {
        introduce(a, b).await;
    }
    let (creators, phones) = (world.client(&creator).await, world.client(&phone).await);
    let (owners, agents) = (world.client(&owner).await, world.client(&agent).await);
    let (from, to) = ((&creator, &creators), (&agent, &agents));
    let space = world
        .team((&owner, &owners), &[from, (&phone, &phones), to])
        .await;
    let gift = world.given(from, space, 1, to).await;
    read(
        (&phone, &phones),
        world.last_word(&creator, space).await,
        space,
    )
    .await;

    let made = phone.endpoint.secrets_made_on(creator.device).await;
    assert_eq!(made.unwrap(), [gift], "what losing that device leaves open");
    let lates = world.client(&late).await;
    join(&world.pki, &owner, &owners, &late, space).await;
    eventually(&phone.endpoint, || async {
        let info = phone.endpoint.space_info(space).await.unwrap();
        info.devices.len() == 5
    })
    .await;
    phone
        .endpoint
        .withdraw_secret(space, gift.handle, None)
        .await
        .unwrap();
    vouched((&phone, &phones)).await;
    let ended = world.last_word(&phone, space).await;
    read(to, ended, space).await;
    assert_eq!(standing(&agent, gift).await, REVOKED);

    read(from, ended, space).await;
    assert_eq!(standing(&creator, gift).await, REVOKED);
    vouched(from).await;
    let last = world.last_word(&creator, space).await;
    read(to, last, space).await;
    assert_eq!(standing(&agent, gift).await, REVOKED);
    for client in [owners, creators, phones, agents, lates] {
        client.close().await;
    }
}

/// §7.11. The server still signs a fresh, empty feed for the same person's
/// other device. It cannot renew the word of the device that made the gift.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_makers_other_device_also_waits_after_three_days_of_silence() {
    let world = World::start();
    let owner = Member::enroll(&world.pki, 7450, PrincipalKind::Human).await;
    let mut maker = Member::enroll(&world.pki, 7451, PrincipalKind::Human).await;
    let phone = maker.link_device(&world.pki, 7452).await;
    introduce(&owner, &maker).await;
    introduce(&owner, &phone).await;
    let owners = world.client(&owner).await;
    let makers = world.client(&maker).await;
    let phones = world.client(&phone).await;
    let space = world
        .team((&owner, &owners), &[(&maker, &makers), (&phone, &phones)])
        .await;
    let gift = world
        .given((&maker, &makers), space, 1, (&phone, &phones))
        .await;
    for client in [owners, makers, phones] {
        client.close().await;
    }
    world.clock.advance(DurationMs::from_hours(72));
    let phones = world.client(&phone).await;
    phones.refresh_use_authority().await.unwrap();
    assert!(stands(&phone, gift).await);
    phones.close().await;
    world.clock.advance(DurationMs::from_millis(1));
    let phones = world.client(&phone).await;
    phones.refresh_use_authority().await.unwrap();
    assert_eq!(standing(&phone, gift).await, SecretStanding::Unknown);
    assert!(phone.endpoint.require_secret_standing(gift).await.is_err());
    let makers = world.client(&maker).await;
    makers.refresh_use_authority().await.unwrap();
    assert!(stands(&maker, gift).await);
    assert_eq!(vouched((&maker, &makers)).await, 1);
    read(
        (&phone, &phones),
        world.last_word(&maker, space).await,
        space,
    )
    .await;
    goes_on(&phone, gift).await;
    for client in [makers, phones] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_word_waits_alone_and_retries_after_repair() {
    let world = World::start();
    let maker = Member::enroll(&world.pki, 7461, PrincipalKind::Human).await;
    let holder = Member::enroll(&world.pki, 7462, PrincipalKind::Agent).await;
    introduce(&maker, &holder).await;
    let (makers, holders) = (world.client(&maker).await, world.client(&holder).await);
    let (from, to) = ((&maker, &makers), (&holder, &holders));
    let space = world.team(from, &[to]).await;
    let mut gifts = [
        world.given(from, space, 1, to).await,
        world.given(from, space, 2, to).await,
    ];
    gifts.sort_by_key(|gift| gift.handle);
    let [first, second] = gifts;
    makers.close().await;
    holders.close().await;
    world.clock.advance(DurationMs::from_hours(73));
    let makers = world.client(&maker).await;
    let holders = world.client(&holder).await;
    holders.refresh_use_authority().await.unwrap();
    assert!(!stands(&holder, second).await);
    let key = [
        space.as_bytes().as_slice(),
        first.handle.as_bytes(),
        maker.device.as_bytes(),
    ]
    .concat();
    let damaged = damage::DamagedBody::record_changed(&holder, "secret-word-heard", key, |bytes| {
        *bytes = vec![0xff]
    });
    assert_eq!(vouched((&maker, &makers)).await, 1);
    read(
        (&holder, &holders),
        world.last_word(&maker, space).await,
        space,
    )
    .await;
    assert!(stands(&holder, second).await, "second renewal in the word");
    damaged.lift();
    assert!(!stands(&holder, first).await);
    vouched((&holder, &holders)).await;
    assert!(stands(&holder, first).await, "delayed renewal");
    makers.close().await;
    holders.close().await;
}
