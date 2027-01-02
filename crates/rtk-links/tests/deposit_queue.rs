mod common;
#[path = "../../rtk-store-pg/tests/support/mod.rs"]
mod pg_tls;

use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{
    deposits::DepositResult, dropbox::*, gateway::PostRequest, machine::*, queue::*, serving::*, *,
};
use rtk_proto::{BrokerId, DeviceCertificate, Scope, Signed};
use rtk_store::*;
use rtk_types::*;
use std::time::Duration;

// Each regression runs through the public broker API on both real storage backends.
macro_rules! both_backends {
    ($name:ident, |$store:ident, $broker:ident, $clock:ident| $body:block) => {
        #[test]
        fn $name() {
            async fn exercise<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
                let $clock = rtk_env::ManualClock::new(NOW);
                let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
                primary
                    .advance_generation(space(), lease.generation, lease.holder)
                    .await
                    .unwrap();
                journal
                    .advance_generation(Scope::Space(space()), lease.generation, lease.holder)
                    .await
                    .unwrap();
                let $store = LinkStore {
                    primary,
                    authority: journal,
                    space: space(),
                    lease,
                    restore: &RestoreDecision::Serve,
                    clock: &$clock,
                    apply: apply_authority::<P::ApplyTxn>,
                };
                let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
                let $broker = BrokerSigner {
                    id: lease.holder,
                    key: &key,
                    compute: pool(),
                };
                // The bound that the broker sets around a request. Without one each call to the store
                // sets its own of 25 ms (§13.4), and on a slow machine that answers in its place.
                let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                rtk_links::serving::lookup_until(deadline, async $body)
                    .await
                    .expect("nothing about a deposit waits inside the store");
            }
            // Match serving.rs: PostgreSQL's TLS constructor needs a larger debug stack.
            std::thread::Builder::new()
                .name(stringify!($name).into())
                .stack_size(8 * 1024 * 1024)
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            exercise(
                                &SqlitePrimaryStore::in_memory().unwrap(),
                                &SqliteJournalStore::in_memory().unwrap(),
                            )
                            .await;
                            let mut cluster = rtk_testkit::PgCluster::start()
                                .await
                                .expect("PostgreSQL is required");
                            let database = cluster.create_database().await;
                            let tls = pg_tls::TlsPools::configure(&mut cluster).await;
                            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(
                                tls.pool(cluster.config(&database), 4),
                            )
                            .await
                            .unwrap();
                            let journal = rtk_store_pg::PostgresJournalStore::from_pool(
                                tls.pool(cluster.config(&database), 4),
                                &primary,
                            )
                            .await
                            .unwrap();
                            exercise(&primary, &journal).await;
                        })
                })
                .unwrap()
                .join()
                .unwrap();
        }
    };
}

/// A live L1 drop box in the store, and the factor its descriptor gives a poster.
async fn drop_box<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    n: u8,
    secret: bool,
    uses: u32,
) -> (Declaration, DepositCredential) {
    drop_box_for(store, n, creator(), secret, uses).await
}

async fn drop_box_for<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    n: u8,
    receiver: PrincipalId,
    secret: bool,
    uses: u32,
) -> (Declaration, DepositCredential) {
    let mut s = spec(n, LinkLevel::L1, LinkVerb::Post);
    s.uses = Some(uses);
    let target = s.receiver.as_mut().unwrap();
    target.secret = secret;
    target.principal = receiver;
    let live = activate(s).0;
    let declaration = live.declaration().clone();
    let fragment =
        urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap());
    let descriptor = seal_box(
        &declaration,
        &fragment,
        None,
        &signer(),
        &mut SeededRng::from_u64(n.into()),
    )
    .unwrap();
    store
        .create(NewLink::dropbox(live, descriptor).unwrap(), vec![n])
        .await
        .unwrap();
    let request = ServeRequest {
        link: declaration.link,
        method: Method::Get,
        authorization: None,
        gateway: None,
        ip: IpClass::Public,
    };
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let broker = BrokerSigner {
        id: store.lease.holder,
        key: &key,
        compute: pool(),
    };
    let served = store
        .serve(request, ready_facts(&facts()), &broker)
        .await
        .unwrap();
    let opened = open_box(
        served.body(),
        &fragment,
        None,
        &certificate(),
        declaration.link,
    )
    .unwrap();
    (declaration, opened.credential)
}

/// `value` sealed to the box, from `depositor` if it is a secret one.
fn sealed(d: &Declaration, depositor: u8, value: &[u8]) -> Deposit {
    let secret = d.receiver.as_ref().unwrap().secret;
    let ciphertext = age::encrypt(&drop_identity().to_public(), value).unwrap();
    let depositor = secret.then(|| PrincipalId::from_bytes([depositor; 16]));
    Deposit::from_age(d, depositor, ciphertext).unwrap()
}

fn bearer(credential: &DepositCredential) -> Admission<'_> {
    Admission::Bearer {
        credential,
        depositor_stands: true,
    }
}

/// The deposit is there, and where it stands.
fn stands(posted: rtk_links::Result<PostResult>) -> ([u8; 32], Standing) {
    match posted {
        Ok(PostResult::Stands(id, standing)) => (id, standing),
        other => panic!("not queued: {other:?}"),
    }
}

async fn post<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    broker: &BrokerSigner<'_>,
    deposit: &Deposit,
    credential: &DepositCredential,
) -> rtk_links::Result<PostResult> {
    store
        .post_deposit(
            posting(deposit),
            bearer(credential),
            IpClass::Oblivious,
            &facts(),
            broker,
        )
        .await
}

async fn accept<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    broker: &BrokerSigner<'_>,
    id: [u8; 32],
    deposit: &Deposit,
) -> rtk_links::Result<DepositResult> {
    let receiver = receiver_of(deposit);
    store
        .accept_deposit(id, acceptance(deposit), receiver, &facts(), broker)
        .await
}

/// The ids that wait for the receiver of `deposit`, in the order it is given them.
async fn waiting<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    receiver: PrincipalId,
) -> Vec<[u8; 32]> {
    let heads = store.waiting_deposits(receiver).await.unwrap();
    heads.into_iter().map(|head| head.id).collect()
}

both_backends!(
    a_deposit_is_redeemed_once_on_its_receivers_acceptance,
    |store, broker, clock| {
        for secret in [false, true] {
            let (d, credential) = drop_box(&store, 20 + u8::from(secret), secret, 2).await;
            let deposit = sealed(&d, 61, b"{\"operation\":\"act\"}");
            // Only the factor from inside the descriptor posts, and only what was authorized.
            let other = DepositCredential::generate(&mut SeededRng::from_u64(101));
            let refused = post(&store, &broker, &deposit, &other).await;
            assert_eq!(refused.unwrap(), PostResult::Refused);
            if secret {
                let mut unsigned = posting(&deposit);
                unsigned.authorization = posting(&sealed(&d, 61, b"another")).authorization;
                let refused = store
                    .post_deposit(
                        unsigned,
                        bearer(&credential),
                        IpClass::Public,
                        &facts(),
                        &broker,
                    )
                    .await;
                assert_eq!(refused.unwrap(), PostResult::Refused);
            }
            assert!(waiting(&store, deposit.receiver).await.is_empty());

            // Posting it again while it waits is the same deposit.
            let (id, standing) = stands(post(&store, &broker, &deposit, &credential).await);
            assert_eq!(standing, Standing::Waiting);
            assert_eq!(
                stands(post(&store, &broker, &deposit, &credential).await),
                (id, Standing::Waiting)
            );
            assert_eq!(waiting(&store, deposit.receiver).await, [id]);
            let stranger = PrincipalId::from_bytes([99; 16]);
            assert!(waiting(&store, stranger).await.is_empty());
            assert!(store.waiting_deposit(stranger, d.link, id).await.is_err());
            assert!(!store.withdraw_deposit(Some(stranger), id).await.unwrap());
            let task = store
                .waiting_deposit(deposit.receiver, d.link, id)
                .await
                .unwrap();
            assert_eq!(task.deposit, deposit);

            // The acceptance is the receiver's own word about exactly this deposit.
            let receiver = receiver_of(&deposit);
            let mut claims = Vec::new();
            let good = acceptance(&deposit).statement;
            claims.push(DepositAcceptance {
                trust_floor: "member".into(),
                ..good.clone()
            });
            claims.push(DepositAcceptance {
                importer: Some(stranger),
                ..good.clone()
            });
            claims.push(DepositAcceptance {
                deposit_digest: [1; 32],
                ..good.clone()
            });
            for claim in claims {
                let claim = Signed::sign(claim, &signer()).unwrap();
                let refused = store
                    .accept_deposit(id, claim, receiver.clone(), &facts(), &broker)
                    .await;
                assert!(refused.is_err());
            }
            let mut by_another = receiver.clone();
            by_another.principal = stranger;
            let refused = store
                .accept_deposit(id, acceptance(&deposit), by_another, &facts(), &broker)
                .await;
            assert!(refused.is_err());
            assert_eq!(store.inspect(d.link).await.unwrap().redemptions(), 0);

            let DepositResult::Redeemed {
                redemption: 1,
                receipt,
            } = accept(&store, &broker, id, &deposit).await.unwrap()
            else {
                panic!("the first redemption of the box")
            };
            receipt.verify(&broker.key.verifying_key()).unwrap();
            assert!(matches!(
                receipt.statement.subject(),
                rtk_proto::ReceiptSubject::Link { link, ip_class }
                    if *link == d.link && ip_class == IpClass::Oblivious.as_str()
            ));
            assert!(waiting(&store, deposit.receiver).await.is_empty());
            assert!(
                store
                    .waiting_deposit(deposit.receiver, d.link, id)
                    .await
                    .is_err()
            );
            // Accepted or posted again, it is the one redemption it already was.
            assert_eq!(
                accept(&store, &broker, id, &deposit).await.unwrap(),
                DepositResult::Redeemed {
                    redemption: 1,
                    receipt: receipt.clone()
                }
            );
            let redeemed = |landed| Standing::Redeemed {
                redemption: 1,
                receipt: (*receipt).clone(),
                landed,
            };
            assert_eq!(
                stands(post(&store, &broker, &deposit, &credential).await),
                (id, redeemed(None))
            );
            assert_eq!(store.inspect(d.link).await.unwrap().redemptions(), 1);

            // What lands has the lowest trust: no operation, no wake (§13.5).
            let world = mls::World::new();
            let mut header = world.device(201).header(space()).statement;
            header.sender_device = device();
            header.request_id = task.request();
            header.kind = Kind::External;
            header.op_class = OpClass::Inform;
            header.effect_class = None;
            header.wake_requested = WakeLevel::None;
            header.wake_targets.clear();
            let land = async |header: rtk_proto::PublicHeader| {
                let header = Signed::sign(header, &signer()).unwrap();
                let annotation = rtk_proto::DeliveryAnnotation {
                    wake_window: None,
                    readmitted: None,
                    proven_parent: None,
                    request_hop_limit: None,
                    claim_exhausted: false,
                    space: space(),
                    seq: Seq(9),
                    generation: Generation(1),
                    delivered_at: NOW,
                    wake_granted: WakeLevel::None,
                    header_digest: header.digest().unwrap(),
                    epoch: 1,
                    franking_tag: rtk_crypto::FrankingTag([0; 32]),
                };
                let annotation = Signed::sign(annotation, broker.key).unwrap();
                store
                    .land_deposit(
                        id,
                        &receiver,
                        &header,
                        annotation.clone(),
                        &broker.key.verifying_key(),
                    )
                    .await
                    .map(|()| annotation)
            };
            let mut waking = header.clone();
            waking.wake_requested = WakeLevel::Normal;
            assert!(land(waking).await.is_err());
            let mut acting = header.clone();
            acting.op_class = OpClass::Act;
            assert!(land(acting).await.is_err());
            let mut unrelated = header.clone();
            unrelated.request_id = RequestId::from_bytes([3; 16]);
            assert!(land(unrelated).await.is_err());
            let mut sealed_secret = header.clone();
            sealed_secret.kind = Kind::Secret;
            if !secret {
                assert!(land(sealed_secret).await.is_err());
            }
            let annotation = land(header).await.unwrap();
            assert_eq!(
                store.deposit_standing(id).await.unwrap(),
                Some(redeemed(Some(annotation)))
            );
        }
    }
);

both_backends!(what_waits_on_a_link_ends_with_it, |store, broker, clock| {
    // Revoked, used up and expired. A deposit accepted afterwards redeems nothing, and what
    // waits on another box is untouched.
    let (kept, kept_credential) = drop_box(&store, 30, true, 9).await;
    let bystander = sealed(&kept, 61, b"bystander");
    let (kept_id, _) = stands(post(&store, &broker, &bystander, &kept_credential).await);
    for n in 31..=33 {
        let (d, credential) = drop_box(&store, n, true, 1).await;
        let first = sealed(&d, 61, b"first");
        let second = sealed(&d, 62, b"second");
        let (first_id, _) = stands(post(&store, &broker, &first, &credential).await);
        let (second_id, _) = stands(post(&store, &broker, &second, &credential).await);
        match n {
            31 => {
                store.revoke(d.link, true, false).await.unwrap();
                assert_eq!(
                    accept(&store, &broker, first_id, &first).await.unwrap(),
                    DepositResult::Refused(Outcome::NotFound)
                );
            }
            32 => {
                let taken = accept(&store, &broker, first_id, &first).await.unwrap();
                assert!(matches!(taken, DepositResult::Redeemed { .. }));
            }
            _ => clock.set(d.expiry),
        }
        let gone = store
            .waiting_deposit(second.receiver, d.link, second_id)
            .await;
        assert_eq!(gone.unwrap_err().outcome(), Outcome::NotFound);
        assert_eq!(store.deposit_standing(second_id).await.unwrap(), None);
        assert_eq!(
            accept(&store, &broker, second_id, &second).await.unwrap(),
            DepositResult::Refused(Outcome::NotFound)
        );
        let late = post(&store, &broker, &sealed(&d, 63, b"late"), &credential).await;
        assert_eq!(late.unwrap(), PostResult::Refused);
        assert_eq!(
            store.inspect(d.link).await.unwrap().redemptions(),
            u32::from(n == 32)
        );
        let left = waiting(&store, bystander.receiver).await;
        assert_eq!(left, if n == 33 { vec![] } else { vec![kept_id] });
    }
});

both_backends!(
    a_deposit_is_judged_again_when_it_is_accepted,
    |store, broker, clock| {
        // §13.8: a burn, a tightening or the creator's lost authority ends a deposit at the post
        // and at the acceptance alike.
        let denials: [fn(&mut ActionFacts); 3] = [
            |facts| facts.burned = true,
            |facts| facts.author_allows = false,
            |facts| facts.creator_authorized = false,
        ];
        let (d, credential) = drop_box(&store, 40, false, 9).await;
        for (n, deny) in denials.into_iter().enumerate() {
            let deposit = sealed(&d, 0, &[n as u8]);
            let mut denied = facts();
            deny(&mut denied);
            let posted = store
                .post_deposit(
                    posting(&deposit),
                    bearer(&credential),
                    IpClass::Public,
                    &denied,
                    &broker,
                )
                .await;
            assert_eq!(posted.unwrap(), PostResult::Refused);
            let (id, _) = stands(post(&store, &broker, &deposit, &credential).await);
            let accepted = store
                .accept_deposit(
                    id,
                    acceptance(&deposit),
                    receiver_of(&deposit),
                    &denied,
                    &broker,
                )
                .await
                .unwrap();
            assert_eq!(accepted, DepositResult::Refused(Outcome::NotFound));
            assert_eq!(store.deposit_standing(id).await.unwrap(), None);
        }
        // Plain content waits for a screen, not for days.
        let (id, _) = stands(post(&store, &broker, &sealed(&d, 0, b"alone"), &credential).await);
        clock.set(NOW.saturating_add(DurationMs::from_secs(31)));
        assert_eq!(store.deposit_standing(id).await.unwrap(), None);
        assert_eq!(store.inspect(d.link).await.unwrap().redemptions(), 0);
    }
);

both_backends!(
    a_full_box_hides_no_other_and_no_depositor_fills_one,
    |store, broker, clock| {
        let (full, credential) = drop_box(&store, 50, true, 100).await;
        let mut on_full = Vec::new();
        for n in 0..MAX_LINK_WAITING as u8 {
            let depositor = 60 + n / MAX_DEPOSITOR_WAITING as u8;
            let deposit = sealed(&full, depositor, &[n]);
            on_full.push(stands(post(&store, &broker, &deposit, &credential).await).0);
            if n == 1 {
                let third = post(&store, &broker, &sealed(&full, 60, b"third"), &credential).await;
                assert_eq!(third.unwrap_err().outcome(), Outcome::Overloaded);
            }
            clock.set(clock_after(&clock));
        }
        let more = post(&store, &broker, &sealed(&full, 90, b"more"), &credential).await;
        assert_eq!(more.unwrap_err().outcome(), Outcome::Overloaded);
        // Another box still takes deposits, and its first is named before the full one's second.
        let (other, credential) = drop_box(&store, 51, true, 100).await;
        let deposit = sealed(&other, 60, b"elsewhere");
        let (elsewhere, _) = stands(post(&store, &broker, &deposit, &credential).await);
        let mut expected = on_full.clone();
        expected.insert(1, elsewhere);
        assert_eq!(waiting(&store, deposit.receiver).await, expected);
        // A place is free again once its deposit is refused.
        let refused = store
            .withdraw_deposit(Some(deposit.receiver), on_full[0])
            .await;
        assert!(refused.unwrap());
        assert_eq!(waiting(&store, deposit.receiver).await.len(), 8);
    }
);

both_backends!(
    one_members_boxes_leave_room_for_the_others,
    |store, broker, clock| {
        // A member's full boxes take a quarter of a space's places and no more.
        let mut last = None;
        for n in 0..32 {
            let (d, credential) = drop_box(&store, 100 + n, false, 100).await;
            for m in 0..MAX_LINK_WAITING as u8 {
                stands(post(&store, &broker, &sealed(&d, 0, &[n, m]), &credential).await);
            }
            last = Some(d);
        }
        let (d, credential) = drop_box(&store, 200, false, 100).await;
        let one_more = post(&store, &broker, &sealed(&d, 0, b"one more"), &credential).await;
        assert_eq!(one_more.unwrap_err().outcome(), Outcome::Overloaded);
        let somebody_else = PrincipalId::from_bytes([77; 16]);
        let (other, credential) = drop_box_for(&store, 201, somebody_else, false, 100).await;
        stands(post(&store, &broker, &sealed(&other, 0, b"theirs"), &credential).await);
        // What lapsed goes when nobody asks, too.
        let lapse = first_lapse(store.primary, space()).await.unwrap().unwrap();
        clock.set(lapse);
        store.drop_lapsed().await.unwrap();
        assert_eq!(first_lapse(store.primary, space()).await.unwrap(), None);
        assert!(waiting(&store, last.unwrap().creator).await.is_empty());
    }
);

fn clock_after(clock: &rtk_env::ManualClock) -> Timestamp {
    rtk_env::Clock::now(clock).saturating_add(DurationMs::from_secs(1))
}

async fn gateway_post<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    n: u8,
    uses: u32,
) -> (Signed<PostRequest>, DeviceCertificate, Deposit, Declaration) {
    let mut s = spec(n, LinkLevel::L3, LinkVerb::Post);
    s.uses = Some(uses);
    let live = activate(s).0;
    let declaration = live.declaration().clone();
    let credential = GatewayCredential::generate(&mut SeededRng::from_u64(n.into()));
    store
        .create(
            NewLink::new(live, None, Some(credential.verifier())).unwrap(),
            vec![1],
        )
        .await
        .unwrap();
    let deposit = Deposit::seal_external(&declaration, b"gateway deposit regression").unwrap();
    let claim = PostRequest {
        request: RequestId::from_bytes([n; 16]),
        link: declaration.link,
        space: declaration.space,
        deposit_digest: deposit.digest().unwrap(),
        expiry: declaration.expiry,
        ip: IpClass::Public,
    };
    let certificate = DeviceCertificate {
        principal: declaration.gateway.as_ref().unwrap().principal,
        ..certificate()
    };
    (
        Signed::sign(claim, &signer()).unwrap(),
        certificate,
        deposit,
        declaration,
    )
}

async fn post_claim<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    broker: &BrokerSigner<'_>,
    claim: Signed<PostRequest>,
    gateway: &DeviceCertificate,
    deposit: &Deposit,
) -> rtk_links::Result<PostResult> {
    store
        .post_through_gateway(claim, gateway.clone(), deposit.clone(), &facts(), broker)
        .await
}

both_backends!(
    only_the_links_gateway_posts_what_it_claims,
    |store, broker, clock| {
        let (claim, gateway, deposit, d) = gateway_post(&store, 181, 3).await;
        let sign = |claim| Signed::sign(claim, &signer()).unwrap();
        let good = claim.statement.clone();
        let mut wrong = vec![
            // Equality expires a claim, even while its link remains live.
            PostRequest {
                expiry: NOW,
                ..good.clone()
            },
            PostRequest {
                expiry: d.expiry.saturating_add(DurationMs::from_millis(1)),
                ..good.clone()
            },
            PostRequest {
                space: SpaceId::from_bytes([93; 16]),
                ..good.clone()
            },
        ];
        let mut other_content = good.clone();
        other_content.deposit_digest[0] ^= 1;
        wrong.push(other_content);
        for claim in wrong {
            let refused = post_claim(&store, &broker, sign(claim), &gateway, &deposit).await;
            assert_eq!(refused.unwrap(), PostResult::Refused);
        }
        let refused = post_claim(&store, &broker, claim.clone(), &certificate(), &deposit).await;
        assert_eq!(
            refused.unwrap(),
            PostResult::Refused,
            "another principal's claim"
        );
        let forger = SigningKey::generate(&mut SeededRng::from_u64(933), KeyClass::Device);
        let forged = Signed::sign(good.clone(), &forger).unwrap();
        let refused = post_claim(&store, &broker, forged, &gateway, &deposit).await;
        assert_eq!(refused.unwrap(), PostResult::Refused);
        let bearer = DepositCredential::generate(&mut SeededRng::from_u64(1));
        let refused = post(&store, &broker, &deposit, &bearer).await;
        assert_eq!(refused.unwrap(), PostResult::Refused);
        assert!(waiting(&store, deposit.receiver).await.is_empty());

        // The gateway seals again to repeat a request; it is the same deposit.
        let (id, _) = stands(post_claim(&store, &broker, claim, &gateway, &deposit).await);
        let again = Deposit::seal_external(&d, b"gateway deposit regression").unwrap();
        let repeated = sign(PostRequest {
            deposit_digest: again.digest().unwrap(),
            ..good.clone()
        });
        assert_eq!(
            stands(post_claim(&store, &broker, repeated.clone(), &gateway, &again).await),
            (id, Standing::Waiting)
        );
        let taken = accept(&store, &broker, id, &deposit).await.unwrap();
        assert!(matches!(
            taken,
            DepositResult::Redeemed { redemption: 1, .. }
        ));
        let (same, standing) =
            stands(post_claim(&store, &broker, repeated, &gateway, &again).await);
        assert_eq!(same, id);
        assert!(matches!(standing, Standing::Redeemed { .. }));
        let permit = store.post_permit(good.clone(), 1, &broker).await.unwrap();
        permit.verify(&broker.key.verifying_key()).unwrap();
        assert_eq!(permit.statement.request, good);

        // A claim that runs out while its deposit waits redeems nothing.
        let brief = PostRequest {
            request: RequestId::from_bytes([7; 16]),
            expiry: NOW.saturating_add(DurationMs::from_secs(5)),
            ..good
        };
        let (id, _) = stands(post_claim(&store, &broker, sign(brief), &gateway, &deposit).await);
        clock.set(NOW.saturating_add(DurationMs::from_secs(5)));
        assert_eq!(
            accept(&store, &broker, id, &deposit).await.unwrap(),
            DepositResult::Refused(Outcome::NotFound)
        );
        assert_eq!(store.inspect(d.link).await.unwrap().redemptions(), 1);
    }
);

both_backends!(
    a_deposit_that_is_there_stands_whatever_its_depositor_or_link_became,
    |store, broker, clock| {
        let (d, credential) = drop_box(&store, 60, true, 9).await;
        let redeemed = sealed(&d, 61, b"redeemed");
        let waiting_one = sealed(&d, 61, b"waiting");
        let (first, _) = stands(post(&store, &broker, &redeemed, &credential).await);
        accept(&store, &broker, first, &redeemed).await.unwrap();
        let (second, _) = stands(post(&store, &broker, &waiting_one, &credential).await);

        let mut ended = facts();
        ended.creator_authorized = false;
        for (depositor_stands, facts) in [(false, facts()), (true, ended)] {
            let repeat = async |deposit: &Deposit| {
                let admission = Admission::Bearer {
                    credential: &credential,
                    depositor_stands,
                };
                store
                    .post_deposit(
                        posting(deposit),
                        admission,
                        IpClass::Public,
                        &facts,
                        &broker,
                    )
                    .await
            };
            let (id, standing) = stands(repeat(&redeemed).await);
            assert_eq!(id, first);
            assert!(matches!(standing, Standing::Redeemed { redemption: 1, .. }));
            assert_eq!(
                stands(repeat(&waiting_one).await),
                (second, Standing::Waiting)
            );
            let new = sealed(&d, 61, b"new");
            assert_eq!(repeat(&new).await.unwrap(), PostResult::Refused);
        }
        assert_eq!(waiting(&store, redeemed.receiver).await, [second]);
    }
);
