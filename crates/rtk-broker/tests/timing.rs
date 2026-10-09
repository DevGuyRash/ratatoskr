//! Uniform not-found timing (LINK-13.4-UNIFORM-NOTFOUND, §13.9): what exists but may not be
//! seen and what does not exist cannot be told apart by their timing. A two-sample
//! Kolmogorov-Smirnov test over interleaved probes does not separate them at the 0.1% level:
//! a private space's refusal against an unknown space's (each a fresh ID, as a scan would
//! name), and an expired link (whose lookup takes the link service a while) against an
//! unknown one. The test binary holds this one test, which measures SQLite and then
//! PostgreSQL, so nothing else loads the machine while it samples.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use rtk_broker::config::{Rate, RateLimits};
use rtk_broker::{LinkRequest, LinkResponse, LinkService};
use rtk_proto::{CursorRead, Frame};
use rtk_types::{Outcome, Seq, SpaceId};

const SAMPLES: usize = 60;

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

/// Assert two samples of `SAMPLES` each are not separated at the 0.1% level.
fn inseparable(what: &str, a: &[Duration], b: &[Duration]) {
    let n = SAMPLES as f64;
    let critical = (-(0.001f64 / 2.0).ln() / 2.0).sqrt() * (2.0 / n).sqrt();
    let statistic = ks_statistic(a, b);
    assert!(
        statistic < critical,
        "{what}: the timings separate (D = {statistic:.3} >= {critical:.3})"
    );
}

/// A link service whose expired link costs a lookup before it answers nothing.
struct Expiring;

impl LinkService for Expiring {
    fn serve(
        &self,
        request: LinkRequest,
    ) -> Pin<Box<dyn Future<Output = Option<LinkResponse>> + Send + '_>> {
        Box::pin(async move {
            if request.id == "expired" {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            None
        })
    }
}

async fn measure(env: Env) {
    let broker = env
        .start(Start {
            links: Some(Arc::new(Expiring)),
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
        for (class, space) in [private, SpaceId::from_bytes(random16())]
            .into_iter()
            .enumerate()
        {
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
    inseparable("a cursor read", &wss[0], &wss[1]);

    let https = Https::new(broker.addr, &env.ca);
    let mut links = [Vec::new(), Vec::new()];
    for _ in 0..SAMPLES {
        let unknown = format!("/l/{}", data_encoding::HEXLOWER.encode(&random16()));
        for (class, path) in ["/l/expired", unknown.as_str()].into_iter().enumerate() {
            let started = Instant::now();
            let reply = https.request("GET", path, Vec::new(), &[]).await;
            links[class].push(started.elapsed());
            assert_eq!(reply.status, 404);
        }
    }
    inseparable("a link fetch", &links[0], &links[1]);

    owner.close().await;
    prober.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_and_unknown_identifiers_take_the_same_time() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        if let Some(env) = Env::new(backend).await {
            measure(env).await;
        }
    }
}
