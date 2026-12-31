//! Uniform not-found timing (LINK-13.4-UNIFORM-NOTFOUND, §13.9): private and unknown cursor
//! reads are timed in pairs of random order and compared by how often chance alone, the same pairs
//! with their halves swapped at random, sets them as far apart. HTTPS lookups use completion
//! barriers and controlled Tokio time: an expired lookup costs five milliseconds, an unknown lookup
//! none, yet neither reply may escape before the same response boundary. Real TLS, storage and I/O
//! are still exercised; host scheduling and TLS handshakes do not affect the controlled clock.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use rtk_broker::config::{Rate, RateLimits};
use rtk_broker::{LinkAnswer, LinkRequest, LinkService};
use rtk_proto::{Cursor, CursorEnd, CursorRead, Frame, SessionResume};
use rtk_types::{Outcome, Seq, SpaceId};

const SAMPLES: usize = 60;
/// How often the pairs are swapped at random to see what chance does.
const SHUFFLES: usize = 9_999;

/// The two-sample Kolmogorov-Smirnov statistic: the largest gap between the samples'
/// empirical distribution functions.
fn ks_statistic(a: &[Duration], b: &[Duration]) -> f64 {
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    a.sort();
    b.sort();
    let (mut i, mut j, mut gap) = (0, 0, 0f64);
    while i < a.len() && j < b.len() {
        let at = a[i].min(b[j]);
        while i < a.len() && a[i] <= at {
            i += 1;
        }
        while j < b.len() && b[j] <= at {
            j += 1;
        }
        let difference = (i as f64 / a.len() as f64 - j as f64 / b.len() as f64).abs();
        gap = gap.max(difference);
    }
    gap
}

/// How likely pairs whose order was drawn at random are to lie at least as far apart as `a` and `b`
/// if it does not matter which half is which. The limit of a KS table asks for independent samples.
/// Taken in a fixed order on a shared machine they were none: equal lookups seemed apart in 28 of 800
/// comparisons, not in one. This holds whatever the machine does, because only the drawn order
/// decides.
fn chance(a: &[Duration], b: &[Duration]) -> f64 {
    assert_eq!(a.len(), b.len());
    let observed = ks_statistic(a, b);
    let as_far = (0..SHUFFLES)
        .filter(|_| {
            let (a, b): (Vec<_>, Vec<_>) = a
                .iter()
                .zip(b)
                .map(|(a, b)| if coin() { (*b, *a) } else { (*a, *b) })
                .unzip();
            ks_statistic(&a, &b) >= observed
        })
        .count();
    (as_far + 1) as f64 / (SHUFFLES + 1) as f64
}

fn coin() -> bool {
    random16()[0] & 1 == 1
}

/// Assert that two samples taken in pairs of random order are not separated at the 0.1% level.
fn inseparable(what: &str, a: &[Duration], b: &[Duration]) {
    let (statistic, chance) = (ks_statistic(a, b), chance(a, b));
    println!("{what}: D = {statistic:.3}, by chance {chance:.4}");
    assert!(
        chance > 0.001,
        "{what}: the timings separate (D = {statistic:.3}, by chance {chance:.4})"
    );
}

/// A link service whose expired link costs a lookup before it answers nothing.
#[derive(Default)]
struct Expiring {
    entered: tokio::sync::Notify,
    finished: tokio::sync::Notify,
}

impl LinkService for Expiring {
    fn serve(&self, request: LinkRequest) -> Pin<Box<dyn Future<Output = LinkAnswer> + Send + '_>> {
        Box::pin(async move {
            self.entered.notify_one();
            if request.id == "stalled" {
                tokio::time::sleep(Duration::from_secs(1)).await;
                panic!("stalled read ran beyond its deadline");
            }
            if request.id == "expired" {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            self.finished.notify_one();
            LinkAnswer::NotFound
        })
    }
}

#[tokio::test]
async fn a_queued_member_read_does_not_report_lost_history() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut other = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let kept = send_text(&mut owner, space, 0, b"kept").await;
    let after = kept.annotation.statement.seq;
    assert!(after.0 > 0);
    let pg = env.pg.as_ref().unwrap();
    let pool = pg.pool(&pg.primary, 1);
    let mut db = pool.get().await.unwrap();
    let lock = db.transaction().await.unwrap();
    lock.batch_execute("LOCK TABLE registers IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let read = CursorRead {
        space,
        after,
        max: 0,
    };
    let resume = SessionResume {
        cursors: vec![Cursor { space, after }],
    };
    // Keep the lock until all replies have arrived. In the old implementation
    // the stranger blocked the actor's departure read ahead of the member.
    tokio::time::timeout(Duration::from_secs(3), async {
        for client in [&mut other, &mut owner] {
            assert_eq!(
                refused(&client.call(&read).await),
                Outcome::TargetUnavailable
            );
            assert_eq!(
                refused(&client.call(&resume).await),
                Outcome::TargetUnavailable
            );
        }
    })
    .await
    .expect("membership waits must be bounded");
    lock.rollback().await.unwrap();
    assert_eq!(refused(&other.call(&read).await), Outcome::NotFound);
    let end = owner.call(&read).await.open::<CursorEnd>().unwrap();
    assert_eq!((end.space, end.through), (space, after));
    assert!(owner.call(&resume).await.is::<rtk_broker::wire::Accepted>());
    owner.close().await;
    other.close().await;
    broker.stop().await;
}

async fn measure(env: Env) {
    let service = Arc::new(Expiring::default());
    let broker = env
        .start(Start {
            links: Some(service.clone()),
            rates: RateLimits {
                link_fetches: Rate {
                    count: 10_000,
                    per_ms: 60_000,
                },
                ..RateLimits::default()
            },
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let private = create_space(&mut owner).await;
    send_text(&mut owner, private, 0, b"members only").await;
    let mut prober = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;

    let mut wss = [Vec::new(), Vec::new()];
    for _ in 0..SAMPLES {
        // Keep the sample index of each class fixed: it names the pair.
        let mut requests = [(0, private), (1, SpaceId::from_bytes(random16()))];
        if coin() {
            requests.reverse();
        }
        for (class, space) in requests {
            let read = CursorRead {
                space,
                after: Seq(0),
                max: 8,
            };
            let frame = Frame::wrap(9, &read).unwrap();
            let started = Instant::now();
            prober.send_frames(vec![frame]).await;
            let reply = prober.response(9).await.unwrap();
            wss[class].push(started.elapsed());
            assert_eq!(refused(&reply), Outcome::NotFound);
        }
    }
    inseparable(&format!("{:?} cursor read", env.backend), &wss[0], &wss[1]);

    // Private and absent spaces both require the same visibility check.
    // Keep its table locked until the reply, so a floor without a deadline fails.
    if let Some(pg) = &env.pg {
        let pool = pg.pool(&pg.primary, 1);
        let mut db = pool.get().await.unwrap();
        let lock = db.transaction().await.unwrap();
        lock.batch_execute("LOCK TABLE registers IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        for space in [private, SpaceId::from_bytes(random16())] {
            let read = CursorRead {
                space,
                after: Seq(0),
                max: 8,
            };
            let reply = tokio::time::timeout(Duration::from_secs(2), prober.call(&read))
                .await
                .expect("a locked table must not hold the refusal");
            assert_eq!(refused(&reply), Outcome::TargetUnavailable);
        }
        lock.rollback().await.unwrap();
    }

    owner.close().await;
    prober.close().await;
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        for _ in 0..SAMPLES {
            let unknown = format!("/l/{}", data_encoding::HEXLOWER.encode(&random16()));
            for path in ["/l/expired", unknown.as_str(), "/l/stalled"] {
                let started = tokio::time::Instant::now();
                let reply = https.request("GET", path, Vec::new(), &[]);
                tokio::pin!(reply);
                // Arrival is observed inside the real server's link service, after TLS and
                // routing. No time advances until the lookup has actually started.
                tokio::select! {
                    _ = service.entered.notified() => {},
                    _ = &mut reply => panic!("reply bypassed the link service"),
                }
                tokio::time::advance(Duration::from_millis(6)).await;
                if path != "/l/stalled" {
                    tokio::select! {
                        _ = service.finished.notified() => {},
                        _ = &mut reply => panic!("not-found escaped before padding"),
                    }
                }
                // A successful request gives the real TLS/HTTP drivers an I/O round trip
                // while time stays frozen, so a missing delay cannot hide behind scheduling.
                assert_eq!(
                    https.request("GET", "/r", Vec::new(), &[]).await.status,
                    200
                );
                rtk_testkit::assert_pending(&mut reply).await;
                tokio::time::advance(Duration::from_millis(243)).await;
                assert_eq!(
                    https.request("GET", "/r", Vec::new(), &[]).await.status,
                    200
                );
                rtk_testkit::assert_pending(&mut reply).await;
                tokio::time::advance(Duration::from_millis(2)).await;
                let reply = reply.await;
                assert_eq!(reply.status, 404);
                assert_eq!(reply.body, b"not-found");
                assert_eq!(started.elapsed(), Duration::from_millis(251));
            }
        }
    })
    .await;

    broker.stop().await;
}

/// Time refusals whose lookups keep the runtime busy for two lengths 0.3 ms apart, each held by
/// `hold` until 25 ms after its request.
async fn held<F: Future<Output = ()>>(
    hold: impl Fn(tokio::time::Instant) -> F,
) -> [Vec<Duration>; 2] {
    let mut samples = [Vec::new(), Vec::new()];
    for _ in 0..SAMPLES {
        let first = usize::from(coin());
        for class in [first, 1 - first] {
            let work = Duration::from_micros(100 + 300 * class as u64);
            let started = tokio::time::Instant::now();
            while started.elapsed() < work {
                std::hint::spin_loop();
            }
            hold(started + Duration::from_millis(25)).await;
            samples[class].push(started.elapsed());
        }
    }
    samples
}

/// The wait itself hides how long the lookup before it took, whatever the store.
async fn the_wait_hides_the_length_of_a_lookup() {
    let [short, long] = held(tokio::time::sleep_until).await;
    // For the record only: a timer alone lets the length through by its phase.
    println!(
        "timer alone: D = {:.3}, by chance {:.4}",
        ks_statistic(&short, &long),
        chance(&short, &long)
    );
    let [short, long] = held(rtk_broker::hold_refusal).await;
    inseparable("held refusal", &short, &long);
}

#[tokio::test]
async fn private_and_unknown_identifiers_take_the_same_time() {
    the_wait_hides_the_length_of_a_lookup().await;
    for backend in [Backend::Sqlite, Backend::Postgres] {
        if let Some(env) = Env::new(backend).await {
            measure(env).await;
        }
    }
}

/// More simultaneous refusals than the alignment pool can accept. Freeze the
/// runtime after the floor, before the extra alignment interval has elapsed.
/// All answers must still complete on the same independent clock.
#[tokio::test]
async fn saturation_does_not_switch_refusals_to_the_runtime_clock() {
    rtk_testkit::with_paused_time(async {
        let floor = tokio::time::Instant::now() + Duration::from_millis(25);
        let replies = futures::future::join_all((0..256).map(|_| rtk_broker::hold_refusal(floor)));
        tokio::pin!(replies);
        rtk_testkit::assert_pending(&mut replies).await;
        tokio::time::advance(Duration::from_millis(26)).await;
        let (done, wait) = std::sync::mpsc::sync_channel(1);
        let mut watchdog =
            tokio::task::spawn_blocking(move || wait.recv_timeout(Duration::from_secs(2)));
        tokio::select! {
            _ = &mut replies => {
                done.send(()).unwrap();
                watchdog.await.unwrap().unwrap();
            }
            _ = &mut watchdog => panic!("refusals waited for another runtime tick"),
        }
    })
    .await;
}

on_both! {
    only_refused_cursor_reads_spend_session_and_account_limits => refused_cursors;
}

async fn refused_cursors(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let mut start = Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    start.rates.refused_cursors = Rate {
        count: 3,
        per_ms: 5000,
    };
    start.rates.refused_cursors_per_session = Rate {
        count: 2,
        per_ms: 5000,
    };
    let broker = env.start(start).await;
    let id = env.org.identity();
    let mut first = Client::connect(broker.addr, &env.ca, &id).await;
    let mut other = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let private = create_space(&mut other).await;
    let missing = SpaceId::from_bytes(random16());
    let read = |space| CursorRead {
        space,
        after: Seq(0),
        max: 0,
    };
    // A returning device visits more spaces than either refusal allowance.
    for _ in 0..8 {
        let space = create_space(&mut first).await;
        assert_eq!(
            first
                .call(&read(space))
                .await
                .open::<CursorEnd>()
                .unwrap()
                .space,
            space
        );
    }
    for space in [private, missing] {
        assert_eq!(refused(&first.call(&read(space)).await), Outcome::NotFound);
    }
    let limited = first.call(&read(private)).await;
    assert_eq!(refused(&limited), Outcome::Overloaded);
    assert_eq!(first.call(&read(missing)).await.body, limited.body);

    // Another device gets a new session but inherits both account charges.
    let second_id = env.org.device_of(id.principal);
    let mut second = Https::new(broker.addr, &env.ca);
    second.establish(&second_id).await.unwrap();
    let ask = |space| second.frames(vec![Frame::wrap(1, &read(space)).unwrap()]);
    assert_eq!(refused(&ask(missing).await[0]), Outcome::NotFound);
    for space in [private, missing] {
        assert_eq!(ask(space).await[0].body, limited.body);
    }
    assert_eq!(
        refused(&other.call(&read(missing)).await),
        Outcome::NotFound
    );
    clock.advance(rtk_types::DurationMs::from_millis(5000));
    assert_eq!(
        refused(&first.call(&read(private)).await),
        Outcome::NotFound
    );
    first.close().await;
    other.close().await;
    broker.stop().await;
}
