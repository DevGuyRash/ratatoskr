//! §§7.1, 19, 23.3. Native pair fixtures, linked only into tests and the coverage example.
mod enrollment;
#[path = "../../../rtk-authority/tests/support/fixture.rs"]
mod fixture;
#[path = "../../../rtk-store-pg/tests/support/mod.rs"]
mod tls;

use rtk_calls::{
    BuildGate,
    keys::{EpochKeys, MediaCrypto},
    machine::*,
};
use rtk_harness::{
    Error,
    coverage::{CombinationRun, PairServices, PairSession},
};
use rtk_store_pg::PostgresPrimaryStore;
use rtk_types::HasOutcome;

type CoverageResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub fn run(hash: [u8; 32], seed: u64) -> CoverageResult<(CombinationRun, bool)> {
    on_coverage_stack(move || run_native(hash, seed))
}

// Both the library-only and native matrices exceed the MSVC debug test stack.
pub fn on_coverage_stack<T: Send + 'static>(
    work: impl FnOnce() -> CoverageResult<T> + Send + 'static,
) -> CoverageResult<T> {
    std::thread::Builder::new()
        .name(
            std::thread::current()
                .name()
                .unwrap_or("coverage")
                .to_owned(),
        )
        .stack_size(8 * 1024 * 1024)
        .spawn(work)?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn run_native(hash: [u8; 32], seed: u64) -> CoverageResult<(CombinationRun, bool)> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut cluster = match runtime.block_on(rtk_testkit::PgCluster::start()) {
        Ok(cluster) => Some(cluster),
        Err(skip) => {
            skip.report();
            None
        }
    };
    let store = if let Some(cluster) = &mut cluster {
        let db = runtime.block_on(cluster.create_database());
        let tls = runtime.block_on(tls::TlsPools::configure(cluster));
        Some(runtime.block_on(PostgresPrimaryStore::from_pool(
            tls.pool(cluster.config(&db), 2),
        ))?)
    } else {
        None
    };
    let report = rtk_harness::coverage::combination_report_with_services(
        hash,
        seed,
        &PairServices {
            runtime: &runtime,
            store: store.as_ref(),
            enrollment: |runtime, digest| runtime.block_on(enrollment::run(digest)),
            archive: |rt| {
                rt.block_on(async {
                    tokio::spawn(async {
                        let pki = crate::common::system_pki();
                        crate::archive::archives(&pki, &pki.sqlite_broker(), false).await;
                    })
                    .await
                    .is_ok()
                })
            },
            promotion: |rt| {
                rt.block_on(async {
                    match tokio::spawn(tls::promotion::run()).await {
                        Ok(Ok(())) => true,
                        Ok(Err(skip)) => {
                            skip.report();
                            false
                        }
                        Err(_) => false,
                    }
                })
            },
            media: |session| media(session).map_err(|error| Error::Refused(error.outcome())),
        },
    )?;
    Ok((report, store.is_some()))
}

fn media(session: &PairSession<'_>) -> Result<[u8; 32], rtk_calls::Error> {
    let gate = BuildGate::for_test();
    let authority = |device| Authority {
        device,
        start: true,
        join: true,
        administer: false,
    };
    let mut call = Call::start(
        gate,
        authority(session.sender),
        StartCall {
            id: CallId([3; 16]),
            space: session.group.space(),
            roster: [session.sender, session.receiver].into(),
            epoch: session.snapshot.epoch,
            bandwidth: Bandwidth {
                downlink_bps: 160_000,
                stream_bps: 80_000,
            },
            mode: SpeakingMode::default(),
        },
    )?;
    for device in [session.sender, session.receiver] {
        call.join(gate, authority(device), SendProfile::HIDDEN_AUDIO)?;
    }
    let mut sender = MediaCrypto::new(EpochKeys::derive(
        &call,
        session.group,
        session.origin,
        session.validation,
        session.sender,
    )?)?;
    let mut receiver = MediaCrypto::new(EpochKeys::derive(
        &call,
        session.group,
        session.destination,
        session.validation,
        session.receiver,
    )?)?;
    let mut encoded = [0; rtk_calls::keys::FRAME_BYTES];
    encoded[..32].copy_from_slice(&rtk_crypto::sha256(session.request));
    let frame = sender.encrypt(&encoded)?;
    let (who, decoded) = receiver.decrypt(&frame)?;
    if who != session.sender
        || decoded.as_slice() != encoded
        || !matches!(
            receiver.decrypt(&frame),
            Err(rtk_calls::Error::DecryptFailed)
        )
    {
        return Err(rtk_calls::Error::Malformed);
    }
    decoded[..32]
        .try_into()
        .map_err(|_| rtk_calls::Error::Malformed)
}
