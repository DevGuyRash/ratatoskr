//! PRD §4.7, §18.1. A home journal alone takes a device out of two spaces,
//! one during a partition, one after it. Both brokers keep running.
use super::*;
use rtk_broker::wire::{IdentityLogRead, IdentityReceipt, IdentitySubmit};
use rtk_proto::{Frame, FrameTransport, TransportError};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

/// Hold the peering stream in both directions without closing it or
/// terminating TLS. Releasing the gate forwards the original bytes.
pub(super) struct Gate {
    pause: watch::Sender<bool>,
    held: Arc<Notify>,
    tasks: tokio::task::JoinSet<()>,
}

impl Gate {
    fn new() -> Self {
        Self {
            pause: watch::channel(false).0,
            held: Arc::new(Notify::new()),
            tasks: tokio::task::JoinSet::new(),
        }
    }

    pub(super) async fn interpose(&mut self, peer: &mut Peer) {
        let address = peer.address;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        peer.address = listener.local_addr().unwrap();
        let pause = self.pause.subscribe();
        let held = self.held.clone();
        self.tasks.spawn(async move {
            loop {
                let (mut one, _) = listener.accept().await.unwrap();
                // The initiating broker can start before the listener.
                let Ok(mut other) = tokio::net::TcpStream::connect(address).await else {
                    continue;
                };
                let (r1, w1) = one.split();
                let (r2, w2) = other.split();
                tokio::select! {
                    _ = relay(r1, w2, pause.clone(), &held) => {}
                    _ = relay(r2, w1, pause.clone(), &held) => {}
                }
            }
        });
    }
}

async fn relay(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    mut pause: watch::Receiver<bool>,
    held: &Notify,
) -> std::io::Result<()> {
    let mut bytes = [0; 8192];
    loop {
        let count = read.read(&mut bytes).await?;
        if count == 0 {
            return Ok(());
        }
        if *pause.borrow() {
            held.notify_one();
            if pause.wait_for(|paused| !paused).await.is_err() {
                return Ok(());
            }
        }
        write.write_all(&bytes[..count]).await?;
    }
}

/// Observe journal reads on each administrator's authenticated session.
type Reads = Arc<Mutex<Vec<IdentityLogRead>>>;
struct Observed<T>(T, Reads, Option<ForeignReplies>);

// B can refuse a lookup before A answers. Keep even those replies out of
// the SDK until the partition heals. The client can cancel recv to send a
// command, so the queue and correlations belong to the connection.
#[derive(Clone)]
struct ForeignReplies {
    org: rtk_types::OrgId,
    pause: watch::Receiver<bool>,
    pending: BTreeSet<u64>,
    held: VecDeque<Frame>,
}

impl<C: rtk_sdk::Connector> rtk_sdk::Connector for Observed<C> {
    type Transport = Observed<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (transport, exporter) = self.0.connect().await?;
        Ok((
            Observed(transport, self.1.clone(), self.2.clone()),
            exporter,
        ))
    }
}

impl<T: FrameTransport> FrameTransport for Observed<T> {
    fn max_frame_len(&self) -> usize {
        self.0.max_frame_len()
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        let Some(replies) = &mut self.2 else {
            return self.0.recv().await;
        };
        loop {
            if !*replies.pause.borrow()
                && let Some(frame) = replies.held.pop_front()
            {
                return Ok(frame);
            }
            let frame = tokio::select! {
                result = self.0.recv() => result?,
                changed = replies.pause.changed(), if !replies.held.is_empty() => {
                    changed.expect("gate alive");
                    continue;
                }
            };
            if !replies.pending.remove(&frame.corr) || !*replies.pause.borrow() {
                return Ok(frame);
            }
            replies.held.push_back(frame);
        }
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        let batch =
            rtk_sdk::SessionBatch::is(&frame).then(|| rtk_sdk::SessionBatch::open(&frame).unwrap());
        self.0.send(frame).await?;
        if let Some(batch) = batch {
            for inner in batch.statement.frames {
                if inner.is::<IdentityLogRead>() {
                    let read: IdentityLogRead = inner.open().unwrap();
                    if let Some(replies) = &mut self.2
                        && *replies.pause.borrow()
                        && read.org == Some(replies.org)
                    {
                        replies.pending.insert(inner.corr);
                    }
                    self.1.lock().unwrap().push(read);
                }
            }
        }
        Ok(())
    }
}

async fn local(world: &World, seed: u64) -> sdk::Member {
    let pki = &world.b_pki;
    sdk::Member::enroll_with_feeds(
        pki,
        seed,
        rtk_proto::PrincipalKind::Human,
        pki.feeds_without_kt(1),
    )
    .await
}

async fn administrator(world: &World, reads: Reads, pause: watch::Receiver<bool>) -> Seat {
    let member = local(world, 9210).await;
    list_b(world, &member).await;
    let address = world.bobs().addr;
    let connector = connector(&world.env, &world.b_pki, address);
    let replies = ForeignReplies {
        org: world.a_pki.org,
        pause,
        pending: BTreeSet::new(),
        held: VecDeque::new(),
    };
    let client = BrokerClient::start_bootstrap(
        member.endpoint.clone(),
        Observed(connector, reads, Some(replies)),
    );
    client.connected(sdk::WAIT).await.unwrap();
    client.refresh_authority().await.unwrap();
    Seat { member, client }
}

async fn lost_device(world: &World) -> (Seat, Seat) {
    // Leave enough earlier principal IDs to fill every ordinary reader.
    for seed in 9300..9364 {
        let mut member = local(world, seed).await;
        if member.principal.as_bytes()[0] < 192 {
            continue;
        }
        let pki = &world.b_pki;
        let outside = member.link_device(pki, 9365).await;
        list_b(world, &member).await;
        let connect = async |member: sdk::Member| {
            let client = client(&world.env, pki, &member, world.bobs().addr);
            client.connected(sdk::WAIT).await.unwrap();
            Seat { member, client }
        };
        let lost = connect(member).await;
        lost.client.refresh_authority().await.unwrap();
        return (lost, connect(outside).await);
    }
    panic!("need a principal late in the ring")
}

async fn earlier(world: &World, admin: &Seat, lost: &Seat) -> Vec<Seat> {
    let mut seats = Vec::new();
    for seed in 9400..9464 {
        let member = sdk::Member::enroll_org_managed(&world.a_pki, seed).await;
        if member.principal >= lost.member.principal {
            continue;
        }
        let client = client(&world.env, &world.a_pki, &member, world.alices().addr);
        client.connected(sdk::WAIT).await.unwrap();
        let seat = Seat { member, client };
        let [a, _] = world.partners();
        seat.member.endpoint.trust_partners(Some(a)).await.unwrap();
        sdk::introduce(&seat.member, &admin.member).await;
        let kind = SpaceKind::Direct {
            peer: admin.member.principal,
        };
        let space = opened(world, &seat, rtk_policy::SpaceTemplate::Direct, kind).await;
        joins(&seat, admin, space).await;
        seats.push(seat);
        if seats.len() == 8 {
            return seats;
        }
    }
    panic!("need eight earlier members")
}

async fn removed(
    endpoint: &rtk_sdk::Endpoint,
    before: &rtk_sdk::SpaceInfo,
    gone: rtk_types::DeviceId,
) {
    let mut expected = before.devices.clone();
    assert!(expected.remove(&gone));
    sdk::eventually(endpoint, || async {
        let now = endpoint.space_info(before.space).await.unwrap();
        now.devices == expected && now.epoch == before.epoch + 1
    })
    .await;
}

async fn journey(backend: Backend, partner_first: bool) {
    logged();
    let mut gate = Gate::new();
    let world = World::peered_through(backend, Some(&mut gate)).await;
    let remote_reads = Reads::default();
    let (alice, observer) = seated_with(&world, |c| Observed(c, remote_reads.clone(), None)).await;
    let reads = Reads::default();
    let admin = administrator(&world, reads.clone(), gate.pause.subscribe()).await;
    let (lost, outside) = lost_device(&world).await;
    let [a, b] = world.partners();
    alice.member.endpoint.trust_partners(Some(a)).await.unwrap();
    for seat in [&admin, &lost] {
        seat.member
            .endpoint
            .trust_partners(Some(b.clone()))
            .await
            .unwrap();
        sdk::introduce(&alice.member, &seat.member).await;
        sdk::introduce(&observer.member, &seat.member).await;
    }
    sdk::introduce(&admin.member, &lost.member).await;
    let mut others = earlier(&world, &admin, &lost).await;
    for (seat, pki) in [(&alice, &world.a_pki), (&admin, &world.b_pki)] {
        let signed = rtk_kt::sign_operator_statement(operator(), &pki.broker).unwrap();
        seat.member
            .endpoint
            .record_broker_operator_statement(signed, None, None)
            .await
            .unwrap();
    }

    // Only the selected spaces admit the lost device. Force both ID orders.
    let mut pair = None;
    for _ in 0..16 {
        let away = opened(
            &world,
            &alice,
            rtk_policy::SpaceTemplate::Team,
            SpaceKind::Group,
        )
        .await;
        let home = own_space(&world, &admin).await;
        if (away < home) == partner_first {
            pair = Some((away, home));
            break;
        }
    }
    let (away, home) = pair.expect("fixture must exercise the requested order");
    joins(&alice, &admin, away).await;
    joins(&alice, &lost, away).await;
    joins(&admin, &observer, home).await;
    joins(&admin, &lost, home).await;
    sdk::confirm_growth(&admin.member, home).await;
    let here = &admin.member.endpoint;
    let there = &alice.member.endpoint;
    let gone = lost.member.device;
    let before = here.space_info(home).await.unwrap();
    let remote = there.space_info(away).await.unwrap();
    for (seat, space) in [(&observer, home), (&admin, away)] {
        let ep = &seat.member.endpoint;
        sdk::eventually(ep, || async {
            ep.space_info(space).await.unwrap().devices.contains(&gone)
        })
        .await;
    }

    // Submit from a device in neither space, without any SDK broadcast or
    // local order to finish. B must discover it in a member journal.
    let signer = &outside.member.endpoint;
    assert!(
        !signer
            .spaces()
            .await
            .unwrap()
            .iter()
            .any(|s| *s == home || *s == away)
    );
    // The journal has that device first. A removal by one that it does not have counts for nobody.
    let linked = lost.member.facts.chain.last().unwrap().clone();
    assert_eq!(linked.certificate.statement.device, outside.member.device);
    let linked = rtk_identity::DeviceSetChange::Admitted {
        certificate: linked.certificate,
        proof: linked.proof,
        signer: linked.signer,
    };
    let removed_by_it = rtk_identity::DeviceSetChange::Removed {
        removal: signer.sign_device_removal(gone).await.unwrap(),
        signer: signer.device_key(),
    };
    for change in [linked, removed_by_it] {
        let record = rtk_identity::IdentityRecord::DeviceSet(change);
        let submit = IdentitySubmit {
            event: rtk_identity::IdentityEvent::Record(record)
                .to_authority()
                .unwrap(),
            authority: None,
        };
        let _: IdentityReceipt = outside.client.request(&submit, sdk::WAIT).await.unwrap();
    }
    assert!(here.departures(home).await.unwrap().is_empty());
    assert!(there.departures(away).await.unwrap().is_empty());

    // A's actual maintenance service must finish without a second test call.
    let a_client = Arc::new(alice.client);
    let runtime = rtkd_core::endpoint::EndpointRuntime::from_endpoint(
        there.clone(),
        world.a_pki.release.clone(),
        world.a_pki.root.verifying_key(),
        alice.member.dir.path().to_owned(),
        Some(a_client.clone()),
    )
    .await
    .unwrap();
    let stop = CancellationToken::new();
    let service = rtkd_core::identity::run_maintenance(
        Arc::new(runtime),
        Default::default(),
        Default::default(),
        stop.clone(),
    );
    gate.pause.send_replace(true);
    reads.lock().unwrap().clear();
    remote_reads.lock().unwrap().clear();
    let check = async {
        let mut waiting_for = "foreign journal traffic";
        let during = async {
            gate.held.notified().await;
            while !reads
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.org == Some(world.a_pki.org))
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            waiting_for = "home removal";
            removed(here, &before, gone).await;
            waiting_for = "observer removal";
            removed(&observer.member.endpoint, &before, gone).await;
            waiting_for = "home delivery";
            say(&admin.member, &admin.client, home, "still reachable").await;
            sdk::eventually(&observer.member.endpoint, || async {
                texts(&observer.member, home)
                    .await
                    .iter()
                    .any(|text| text == "still reachable")
            })
            .await;
            // Observe A asking for precisely the missing journal while the
            // link is still blocked, before letting its read complete.
            waiting_for = "partner journal request";
            while !remote_reads
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.principal == lost.member.principal && r.space == Some(away))
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let unchanged = there.space_info(away).await.unwrap();
            assert_eq!(
                (unchanged.epoch, unchanged.devices),
                (remote.epoch, remote.devices.clone())
            );
            let requests = reads.lock().unwrap();
            for peer in &others {
                let count = requests
                    .iter()
                    .filter(|r| r.principal == peer.member.principal)
                    .count();
                assert!(count <= 1);
            }
            let target = requests
                .iter()
                .find(|r| r.principal == lost.member.principal)
                .unwrap();
            assert_eq!((target.space, target.after), (Some(home), 0));
        };
        let result = tokio::time::timeout(Duration::from_secs(18), during).await;
        gate.pause.send_replace(false);
        result.unwrap_or_else(|_| panic!("timed out waiting for {waiting_for} while A was silent"));
        tokio::time::timeout(PATIENCE, async {
            loop {
                if !there
                    .space_info(away)
                    .await
                    .unwrap()
                    .devices
                    .contains(&gone)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            removed(there, &remote, gone).await;
            removed(here, &remote, gone).await;
        })
        .await
        .expect("the remote admin follows automatically");
        removed(here, &before, gone).await;
        stop.cancel();
    };
    let ((), round, ()) = tokio::join!(
        service,
        rtkd_core::identity::maintain_with(here, &admin.client, None),
        check
    );
    round.unwrap();
    sdk::close_broker_client(a_client).await;
    others.extend([admin, observer, lost, outside]);
    world.close(others).await;
    gate.tasks.abort_all();
    while let Some(result) = gate.tasks.join_next().await {
        assert!(result.unwrap_err().is_cancelled());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partner_first_sqlite() {
    rtk_testkit::boxed(|| journey(Backend::Sqlite, true)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_first_postgres() {
    rtk_testkit::boxed(|| journey(Backend::Postgres, false)).await;
}
