//! PRD §15.3. Full-size, wall-clock workloads against the standalone broker.
//! Run in release mode, one at a time, with TMPDIR on persistent storage.
use super::{common::*, support};
use futures::{StreamExt, stream};
use rtk_proto::SendAccepted;
#[cfg(target_os = "linux")]
use rtk_proto::{Cursor, Frame, SessionResume};
#[cfg(target_os = "linux")]
use rtk_types::Seq;
use rtk_types::{Outcome, SpaceId, WakeLevel};
use std::{net::SocketAddr, time::Duration};
use tokio::time::{Instant, sleep_until};

use support::measure;

async fn broker(env: &Env, extra: &str) -> (support::Process, SocketAddr) {
    let config = write_config(env, &env.path("broker"), extra);
    let (process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    (process, address)
}

async fn connect(env: &Env, address: SocketAddr, identities: &[Identity]) -> Vec<Client> {
    stream::iter(identities)
        .map(|id| Client::connect(address, &env.ca, id))
        .buffered(16)
        .collect()
        .await
}

/// Both the CI and full W2 cases leave the laggards without receipts.
pub(super) async fn check_hot_queues(
    env: &Env,
    space: SpaceId,
    sender: &Identity,
    laggards: &[Identity],
    limit: i64,
) {
    let space_param = || SqlParam::Bytes(space.as_bytes().to_vec());
    let sender_param = || SqlParam::Bytes(sender.device.as_bytes().to_vec());
    // Sequence one is the founding policy notice. All later sends are the founder's own.
    let echoes = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id=$1 AND recipient=$2 AND seq>1",
            &[space_param(), sender_param()],
        )
        .await;
    assert_eq!(echoes, 0, "the sender must not queue its own messages");
    for (i, member) in laggards.iter().enumerate() {
        let pointers = env
            .query_count(
                Db::Primary,
                "SELECT count(*) FROM queue_pointers WHERE space_id=$1 AND recipient=$2",
                &[
                    space_param(),
                    SqlParam::Bytes(member.device.as_bytes().to_vec()),
                ],
            )
            .await;
        assert_eq!(
            pointers, limit,
            "laggard {i} queue must stop at recipient_queue_limit"
        );
    }
    let total = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id=$1 AND recipient<>$2",
            &[space_param(), sender_param()],
        )
        .await;
    assert_eq!(
        total,
        laggards.len() as i64 * limit,
        "acknowledged queues must drain"
    );
}

#[cfg(target_os = "linux")]
fn check_payload(item: &Item, space: SpaceId, first: u64, index: u64) {
    assert_eq!(item.space(), space);
    assert_eq!(item.seq(), first + index);
    let bytes = item.body().expect("application delivery");
    assert_eq!(bytes.len(), 16 * 1024);
    assert_eq!(&bytes[..8], &index.to_be_bytes());
}

#[cfg(target_os = "linux")]
async fn probe(quiet: &mut [(Client, SpaceId)]) -> Vec<Duration> {
    let start = Instant::now();
    let mut jobs = futures::stream::FuturesOrdered::new();
    for (index, (client, space)) in quiet.iter_mut().enumerate() {
        jobs.push_back(async move {
            let mut samples = Vec::with_capacity(1200);
            for i in 0..1200u32 {
                let due = start
                    + Duration::from_millis(500) * i
                    + Duration::from_millis(50 * index as u64);
                sleep_until(due).await;
                send_text(client, *space, 0, &i.to_be_bytes()).await;
                samples.push(due.elapsed());
            }
            measure("W2 other-space scheduled to accepted", &mut samples)
        });
    }
    jobs.collect().await
}

#[cfg(target_os = "linux")]
async fn acknowledge(client: &mut Client, item: &Item) {
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts, Signed};
    let receipt = Receipt::new(
        ReceiptKind::DeliveredToEndpoint,
        ReceiptSubject::Message(item.annotation().statement.message_ref()),
        Issuer::Device(client.id.device),
        now(),
    )
    .unwrap();
    let frame = client
        .call(&Receipts {
            receipts: vec![Signed::sign(receipt, &client.id.key).unwrap()],
        })
        .await;
    open_or_refusal::<rtk_broker::wire::Accepted>(&frame).unwrap();
}

#[cfg(target_os = "linux")]
fn peak_rss_kib(process: &support::Process) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{}/status", process.child.id())).unwrap();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "PRD §15.3 W2 requires a matched ten-minute baseline and ten minutes of live traffic and a dedicated reference host"]
async fn w2_hot_space() {
    const MESSAGES: u64 = 30_000;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (process, addr) = broker(
        &env,
        "idle_timeout_ms = 3600000\nspace_mailbox = 512\nrecipient_queue_limit = 128\ncatch_up_page = 64\n",
    )
    .await;
    let mut sender = Client::connect(addr, &env.ca, &env.org.identity()).await;
    let mut quiet = Vec::new();
    for _ in 0..9 {
        let mut client = Client::connect(addr, &env.ca, &env.org.identity()).await;
        let id = create_space(&mut client).await;
        quiet.push((client, id));
    }
    let space = create_space(&mut sender).await;
    let members: Vec<_> = (0..299).map(|_| env.org.identity()).collect();
    let mut epoch = 0;
    let mut added = 0;
    for batch in members.chunks(100) {
        added = add_members(&mut sender, space, epoch, &batch.iter().collect::<Vec<_>>()).await;
        epoch += 1;
    }
    eprintln!("W2 one shard, nine quiet spaces, 1200 matched probes per space and phase");
    let idle = probe(&mut quiet).await;
    let mut slow = Vec::new();
    for id in &members[..30] {
        let mut lag = Https::new(addr, &env.ca);
        lag.establish(id).await.unwrap();
        let cursor = SessionResume {
            cursors: vec![Cursor {
                space,
                after: Seq(added),
            }],
        };
        let response = lag.frames(vec![Frame::wrap(1, &cursor).unwrap()]).await;
        open_or_refusal::<rtk_broker::wire::Accepted>(&response[0]).unwrap();
        assert!(lag.poll(10).await.is_empty());
        slow.push(lag);
    }
    let mut readers = tokio::task::JoinSet::new();
    let live_clients = connect(&env, addr, &members[30..]).await;
    let warm = send_text(&mut sender, space, epoch, b"before lag").await;
    added += 1;
    assert_eq!(warm.annotation.statement.seq.0, added);
    for lag in &slow {
        let frames = lag.poll(1000).await;
        let messages: Vec<_> = frames.iter().filter_map(Item::from_frame).collect();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].seq(), added);
        assert_eq!(messages[0].body().unwrap(), b"before lag");
    }
    for mut live in live_clients {
        resume(&mut live, space, added).await;
        readers.spawn(async move {
            let mut seen = 0;
            while seen < MESSAGES {
                let frame = live
                    .next(Duration::from_secs(120))
                    .await
                    .expect("live delivery");
                if let Some(item) = Item::from_frame(&frame) {
                    check_payload(&item, space, added + 1, seen);
                    seen += 1;
                    if seen.is_multiple_of(128) || seen == MESSAGES {
                        acknowledge(&mut live, &item).await;
                    }
                }
            }
            live.abort();
        });
    }
    let mut samples = Vec::new();
    let initial_rss = peak_rss_kib(&process);
    let mut plateau = 0;
    let mut overloads = 0;
    let mut forwarded = 0;
    let produce = async {
        let start = Instant::now();
        let mut payload = vec![7; 16 * 1024];
        for index in 0..MESSAGES {
            let due = start + Duration::from_millis(index * 20);
            sleep_until(due).await;
            payload[..8].copy_from_slice(&index.to_be_bytes());
            let sent = Instant::now();
            let request = message(&sender.id, space, epoch, &Spec::text(), &payload);
            let reply: SendAccepted = loop {
                let response = sender.call(&request).await;
                forwarded += sender.drain_unsolicited();
                match open_or_refusal(&response) {
                    Ok(accepted) => break accepted,
                    Err(Outcome::Overloaded) if sent.elapsed() < WAIT => {
                        overloads += 1;
                        let delay =
                            retry_after(&response).expect("overload must advertise retry-after");
                        tokio::time::sleep(Duration::from_millis(delay.as_millis())).await;
                    }
                    Err(error) => panic!("hot-space request {index}: {error}"),
                }
            };
            samples.push(due.elapsed());
            if index == 2999 {
                plateau = peak_rss_kib(&process);
            }
            assert_eq!(reply.annotation.statement.seq.0, added + index + 1);
            if (index + 1) % 3000 == 0 {
                eprintln!(
                    "W2 delivered={} elapsed={:?} peak_rss_kib={}",
                    index + 1,
                    start.elapsed(),
                    peak_rss_kib(&process)
                );
            }
        }
        start.elapsed()
    };
    let deliveries = async {
        while let Some(done) = readers.join_next().await {
            done.unwrap();
        }
    };
    let (elapsed, loaded, ()) = tokio::time::timeout(Duration::from_secs(900), async {
        tokio::join!(produce, probe(&mut quiet), deliveries)
    })
    .await
    .expect("10 minute traffic and live deliveries did not finish within 15 minutes");
    measure("W2 hot-space acceptance", &mut samples);
    eprintln!(
        "W2 initial={initial_rss} plateau={plateau} KiB elapsed={elapsed:?} overloads={overloads} forwarded={forwarded}"
    );
    let space_param = || SqlParam::Bytes(space.as_bytes().to_vec());
    let live_cursors = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM cursors WHERE space_id = $1 AND cursor = $2",
            &[space_param(), SqlParam::Int((added + MESSAGES) as i64)],
        )
        .await;
    assert_eq!(live_cursors, 269);
    check_hot_queues(&env, space, &sender.id, &members[..30], 128).await;
    let catch_up = async {
        stream::iter(slow)
            .for_each_concurrent(8, |lag| async move {
                let mut seen = 0;
                while seen < MESSAGES {
                    for frame in lag.poll(1000).await {
                        if let Some(item) = Item::from_frame(&frame) {
                            check_payload(&item, space, added + 1, seen);
                            seen += 1;
                        }
                    }
                }
                assert_eq!(seen, MESSAGES);
            })
            .await
    };
    tokio::time::timeout(Duration::from_secs(600), catch_up)
        .await
        .expect("all 30 recipients replay the complete ten-minute history");
    eprintln!("W2 269 live recipients, 30 lagging recipients fully caught up, 30000 messages each");
    let peak = peak_rss_kib(&process);
    let ratios: Vec<_> = loaded
        .iter()
        .zip(&idle)
        .map(|(a, b)| a.as_secs_f64() / b.as_secs_f64())
        .collect();
    eprintln!("W2 loaded/idle per space {ratios:.3?}, peak including replay {peak} KiB");
    // Even one unbounded recipient retaining all post-plateau ciphertext
    // would exceed this growth bound before accounting for framing overhead.
    assert!(peak.saturating_sub(plateau) < (MESSAGES - 3000) * 16);
    assert!(elapsed < Duration::from_secs(601), "50 msg/s target missed");
    assert_eq!(ratios.len(), 9);
    assert!(
        ratios.iter().all(|ratio| *ratio <= 2.),
        "p99 in a quiet space more than doubled"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "PRD §15.3 W4 requires 500 live recipient sessions"]
async fn w4_wake_storm() {
    wake_grants(10, 50, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn w4_budget_smoke() {
    wake_grants(1, 3, false).await;
}

async fn wake_grants(groups: usize, budget: usize, reference: bool) {
    let first = budget - 1;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (_process, address) =
        broker(&env, &format!("wake_window_ms = 60000\nwake_sender_budget = {budget}\nwake_recipient_budget = 1\nidle_timeout_ms = 1800000\n")).await;
    let mut bursts = Vec::new();
    let mut receivers = Vec::new();
    for _ in 0..groups {
        let mut owner = Client::connect(address, &env.ca, &env.org.identity()).await;
        let ids: Vec<_> = (0..=budget).map(|_| env.org.identity()).collect();
        let space = create_space(&mut owner).await;
        let added = add_members(&mut owner, space, 0, &ids.iter().collect::<Vec<_>>()).await;
        for (index, mut client) in connect(&env, address, &ids).await.into_iter().enumerate() {
            resume(&mut client, space, added).await;
            receivers.push((index, client, space, added));
        }
        bursts.push((owner, space, ids));
    }
    let start = Instant::now();
    let send =
        stream::iter(bursts).for_each_concurrent(groups, |(mut sender, space, ids)| async move {
            // The second burst coalesces. Raising the level bypasses that
            // window but exhausts the first recipient's single grant. The last
            // two fresh targets straddle the sender's remaining grant.
            for (index, (targets, level, reduced)) in [
                (0..first, WakeLevel::Normal, false),
                (0..first, WakeLevel::Normal, true),
                (0..1, WakeLevel::Urgent, true),
                (first..budget, WakeLevel::Normal, false),
                (budget..budget + 1, WakeLevel::Normal, true),
            ]
            .into_iter()
            .enumerate()
            {
                let spec = Spec::text().wake(level, ids[targets].iter().map(|id| id.principal));
                let request = message(&sender.id, space, 1, &spec, &[index as u8]);
                let reply: SendAccepted = open_or_refusal(&sender.call(&request).await).unwrap();
                assert_eq!(
                    reply.wake,
                    reduced.then_some(Outcome::WakeDowngraded {
                        reason: Some(rtk_types::WakeReason::RateLimit)
                    })
                );
            }
        });
    let receive = stream::iter(receivers)
        .map(|(index, mut client, space, added)| async move {
            let mut latency = None;
            for n in 0..5 {
                let received = items_through(&mut client, added + n + 1, WAIT).await;
                assert_eq!(received.len(), 1);
                let item = &received[0];
                assert_eq!(item.space(), space);
                assert_eq!(item.body().unwrap(), [n as u8]);
                let wakes = (index < first && n == 0) || (index == first && n == 3);
                assert_eq!(
                    item.annotation().statement.wake_granted,
                    if wakes {
                        WakeLevel::Normal
                    } else {
                        WakeLevel::None
                    }
                );
                if wakes {
                    latency = Some(start.elapsed());
                }
            }
            client.abort();
            latency
        })
        .buffer_unordered(groups * (budget + 1))
        .collect::<Vec<_>>();
    let ((), grants) = tokio::join!(send, receive);
    let mut wakes: Vec<_> = grants.into_iter().flatten().collect();
    assert_eq!(wakes.len(), groups * budget);
    if !reference {
        return;
    }
    measure("W4 wake", &mut wakes);
    assert!(
        wakes[wakes.len() - 1] < Duration::from_secs(1),
        "wake storm exceeded one second"
    );
}

/// 190 background spaces spread the dormant fleet across 90 active senders
/// and 190 active readers. Ten more spaces carry MLS messages all the way to
/// SDK dispatch on 20 agents. All 300 sessions share the same broker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "PRD §15.3 W1 requires a dedicated reference host"]
async fn w1_fleet() {
    use super::sdk;
    use rtk_proto::{Payload, PrincipalKind, TextPayload};
    use rtk_sdk::{BrokerClient, Compose, SpaceKind};
    support::binary("rtk-broker", "rtk-broker").await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.path("broker");
    std::fs::create_dir_all(&state).unwrap();
    support::private(&state.join("broker.seed"), &env.seed);
    let (pki, anchor) = super::broker_pki(&env);
    let mut agents = Vec::new();
    for i in 0..20 {
        let member = sdk::Member::enroll(&pki, 8500 + i, PrincipalKind::Agent).await;
        let identity = member.endpoint.identity().await.unwrap();
        let entry = rtk_kt::KtEntry {
            principal: member.principal,
            devices: vec![identity.certificate.statement],
            custodian_keys: Vec::new(),
            controller_set: identity.credential.statement.controller_set.clone(),
            credentials: vec![identity.credential.statement],
            attributes: Vec::new(),
        };
        std::fs::write(
            state.join(format!("kt-bootstrap-{i}.rce")),
            rtk_codec::to_vec(&entry).unwrap(),
        )
        .unwrap();
        agents.push(member);
    }
    let config = write_config_for(
        &env,
        &state,
        &Stores::main(&env),
        &[&anchor, &env.org.anchor],
        "idle_timeout_ms = 1800000\n",
    );
    let (_process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let network = sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]);
    let start_client = |member: &sdk::Member| {
        BrokerClient::start_bootstrap(
            member.endpoint.clone(),
            super::pki::connector(network.clone(), address),
        )
    };
    let mut pairs = Vec::new();
    for pair in agents.as_chunks::<2>().0 {
        let (a, b) = (&pair[0], &pair[1]);
        for member in pair {
            member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
        }
        sdk::introduce(a, b).await;
        let alice = start_client(a);
        let bob = start_client(b);
        alice.connected(WAIT).await.unwrap();
        bob.connected(WAIT).await.unwrap();
        let space = a
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Swarm),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        a.endpoint.publish_space(&alice, space).await.unwrap();
        alice.flush();
        bob.flush();
        sdk::join(&pki, a, &alice, b, space).await;
        a.endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
        b.endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
        let thread = a.endpoint.space_info(space).await.unwrap().main_thread;
        pairs.push((alice, bob, space, thread));
    }
    let ids: Vec<_> = (0..280).map(|_| env.org.identity()).collect();
    let mut senders = connect(&env, address, &ids).await;
    let mut listeners = senders.split_off(90);
    let mut spaces = Vec::new();
    let mut readers = Vec::with_capacity(190);
    for (index, mut reader) in listeners.drain(..).enumerate() {
        let sender = &mut senders[index % 90];
        let space = create_space(sender).await;
        let mut others = (0..26 + usize::from(index < 60))
            .map(|_| env.org.identity())
            .collect::<Vec<_>>();
        others.push(reader.id.clone());
        let added = add_members(sender, space, 0, &others.iter().collect::<Vec<_>>()).await;
        resume(&mut reader, space, added).await;
        spaces.push(space);
        readers.push((reader, added));
    }
    for member in &agents {
        member.endpoint.apply_feeds(pki.feeds(3)).await.unwrap();
    }
    let mut listener_tasks = tokio::task::JoinSet::new();
    for (index, (mut reader, added)) in readers.into_iter().enumerate() {
        listener_tasks.spawn(async move {
            for (count, n) in (index..1080usize).step_by(190).enumerate() {
                let items = items_through(
                    &mut reader,
                    added + count as u64 + 1,
                    Duration::from_secs(120),
                )
                .await;
                assert_eq!(items.len(), 1);
                let body = items[0].body().unwrap();
                assert_eq!(body.len(), 4096);
                assert_eq!(&body[..8], &(n as u64).to_be_bytes());
            }
            reader
        });
    }
    eprintln!("W1 300 active, 5000 dormant, 200 spaces provisioned");
    let start = Instant::now();
    let traffic = async {
        let mut latencies = Vec::new();
        let mut payload = vec![0; 4096];
        for n in 0..1080usize {
            let slot = n + n / 9 + 1;
            let due = start + Duration::from_millis(50 * slot as u64);
            sleep_until(due).await;
            payload[..8].copy_from_slice(&(n as u64).to_be_bytes());
            let index = n % 190;
            send_text(&mut senders[index % 90], spaces[index], 1, &payload).await;
            latencies.push(due.elapsed());
        }
        latencies
    };
    let wakes = async {
        let mut accepted = Vec::new();
        let mut latencies = Vec::new();
        for n in 0..120usize {
            let index = n % 10;
            let (alice, _bob, space, thread) = &pairs[index];
            let (from, to) = (&agents[2 * index], &agents[2 * index + 1]);
            let mut msg = Compose::new(
                *space,
                *thread,
                Payload::Text(TextPayload {
                    text: format!("{n:04096}"),
                    supersedes: None,
                }),
            );
            msg.wake = WakeLevel::Normal;
            msg.wake_targets.insert(to.principal);
            let sent = start + Duration::from_millis(500 * n as u64);
            sleep_until(sent).await;
            let id = from.endpoint.send(msg).await.unwrap();
            let seq = alice.wait_accepted(id, WAIT).await.unwrap();
            accepted.push(sent.elapsed());
            let reference = from.endpoint.sent_ref(id).await.unwrap();
            sdk::eventually(&to.endpoint, || async {
                to.endpoint.space_info(*space).await.unwrap().cursor >= seq
            })
            .await;
            let delivered = to.endpoint.dispatch(reference).await.unwrap();
            latencies.push(sent.elapsed());
            assert_eq!(delivered.level, WakeLevel::Normal);
            assert_eq!(delivered.sender, from.principal);
            to.endpoint.injected(reference).await.unwrap();
        }
        (
            accepted,
            measure("W1 SDK wake through dispatch", &mut latencies),
        )
    };
    let (mut acceptances, (sdk_acceptances, dispatched)) = tokio::join!(traffic, wakes);
    let elapsed = start.elapsed();
    acceptances.extend(sdk_acceptances);
    assert_eq!(acceptances.len(), 1200);
    let accepted = measure(
        "W1 client submit through broker acceptance",
        &mut acceptances,
    );
    while let Some(done) = listener_tasks.join_next().await {
        done.unwrap().abort();
    }
    for (a, b, _, _) in pairs {
        a.close().await;
        b.close().await;
    }
    eprintln!("W1 1200 messages elapsed={elapsed:?}");
    assert!(elapsed < Duration::from_secs(61));
    assert!(accepted < Duration::from_millis(50));
    assert!(dispatched < Duration::from_secs(1));
}
