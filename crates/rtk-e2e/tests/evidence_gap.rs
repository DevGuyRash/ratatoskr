//! PRD §19 step 4, §20.1. The shipped broker, restored from a backup that cannot prove its evidence
//! journal complete, and endpoints that ask it what they may settle.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/broker_pki.rs"]
mod pki;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;

use common::{Backend, Env, Start, Stores, WAIT};
use rtk_proto::{PrincipalKind, Resolution, Scope};
use rtk_sdk::{BrokerClient, EffectOutcome, EffectRunner, SdkError};
use rtk_types::{DurationMs, Generation, RequestId, SpaceId, WakeLevel};
use std::sync::atomic::{AtomicUsize, Ordering};

/// An outside system whose answer never says whether it acted.
struct NoAnswer(AtomicUsize);
impl rtk_sdk::ExternalSystem for NoAnswer {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        rtk_sdk::ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        "https://pager.invalid/notify"
    }
    async fn call(&self, _: &rtk_sdk::EffectPermit, _: &str, _: &[u8]) -> rtk_sdk::CallResult {
        self.0.fetch_add(1, Ordering::SeqCst);
        rtk_sdk::CallResult::Ambiguous(rtk_sdk::ExternalResponse {
            status: None,
            body: vec![],
        })
    }
    async fn lookup(&self, _: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::Unknown
    }
}

struct Pair {
    owner: sdk::Member,
    executor: sdk::Member,
    author: BrokerClient,
    worker: BrokerClient,
    space: SpaceId,
}

impl Pair {
    /// The executor's one attempt at an effect whose outcome stays unknown. The owner's device made
    /// none, and holds the executor's sealed copy.
    async fn submit(&self) -> RequestId {
        let owner = &self.owner.endpoint;
        let capability = owner
            .grant_capability(
                self.space,
                owner.device_key(),
                [rtk_policy::Right::new(sdk::NOTIFY_E3).unwrap()].into(),
                DurationMs::from_mins(30),
            )
            .await
            .unwrap();
        let (outbox, request) = owner
            .request(rtk_sdk::RequestSpec {
                space: self.space,
                thread: owner.space_info(self.space).await.unwrap().main_thread,
                op: sdk::NOTIFY_E3.into(),
                args: vec![],
                capability,
                deadline: owner.now().saturating_add(DurationMs::from_hours(1)),
                parent: None,
                audience: rtk_proto::Audience::ThreadSubscribers,
                wake: WakeLevel::Normal,
                wake_targets: [self.executor.principal].into(),
            })
            .await
            .unwrap();
        let seq = self.author.wait_accepted(outbox, WAIT).await.unwrap();
        sdk::eventually(&self.executor.endpoint, || async {
            let inbox = self.executor.endpoint.inbox().await.unwrap();
            inbox.iter().any(|entry| entry.message.seq == seq)
        })
        .await;
        request
    }

    async fn execute(&self, request: RequestId, sink: &NoAnswer) {
        let owner = &self.owner.endpoint;
        let runner = EffectRunner::new(self.executor.endpoint.clone());
        runner
            .claim(&self.worker, self.space, request, Generation(1))
            .await
            .unwrap();
        let outcome = runner
            .run(&self.worker, self.space, request, sink)
            .await
            .unwrap();
        assert_eq!(outcome, EffectOutcome::OutcomeUnknown { reason: None });
        let reconciler = EffectRunner::new(owner.clone());
        sdk::eventually(owner, || async {
            let known = reconciler.known_attempts(self.space, request).await;
            known.unwrap().len() == 1
        })
        .await;
    }

    /// The owner's device settles `request` with nothing but its token.
    async fn settles(&self, request: RequestId) -> rtk_sdk::Result<()> {
        EffectRunner::new(self.owner.endpoint.clone())
            .reconcile(
                &self.author,
                self.space,
                request,
                Resolution::ConfirmedNotDone,
                String::new(),
            )
            .await
    }

    /// The owner's device reads the whole evidence journal in its present session.
    async fn reads_the_journal(&self) {
        tokio::time::timeout(WAIT, async {
            while self.author.synchronize_evidence(self.space).await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the restarted broker shows its journal");
    }
}

/// A restore marks what was open, and the mark outlives the next ordinary start, when the broker
/// serves its journal again as if nothing were missing. A device that made no attempt learns of the
/// gap from the broker alone: with its token it gets a proposal, and nothing is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_settles_no_effect_the_restored_broker_marked() {
    boundary(Backend::Sqlite, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_backup_attempt_sqlite() {
    boundary(Backend::Sqlite, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn post_backup_attempt_postgres() {
    boundary(Backend::Postgres, true).await;
}

/// Two members of one space, connected to a broker over the stores of `env`. It listens at the same
/// address whenever it is started again with these options.
async fn connected(env: &Env) -> (Pair, common::TestBroker, Start) {
    let (pki, anchor) = pki::broker_pki(env);
    let owner = sdk::Member::enroll(&pki, 7901, PrincipalKind::Human).await;
    let executor = sdk::Member::enroll(&pki, 7902, PrincipalKind::Agent).await;
    let options = Start {
        trust: Some(vec![env.org.anchor.clone(), anchor]),
        ..Default::default()
    };
    let broker = env.start(options.clone()).await;
    let address = broker.addr;
    let options = Start {
        listen: Some(address),
        ..options
    };
    for member in [&owner, &executor] {
        let identity = member.endpoint.identity().await.unwrap();
        let entry = rtk_kt::KtEntry {
            principal: member.principal,
            devices: vec![identity.certificate.statement],
            custodian_keys: vec![],
            controller_set: identity.credential.statement.controller_set.clone(),
            credentials: vec![identity.credential.statement],
            attributes: vec![],
        };
        let of = rtk_kt::LookupIdentifier::Principal(member.principal);
        broker.running.kt_append(of, entry).await;
    }
    sdk::introduce(&owner, &executor).await;
    for member in [&owner, &executor] {
        member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    }
    let start = |member: &sdk::Member| {
        BrokerClient::start_bootstrap(
            member.endpoint.clone(),
            pki::connector(
                sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]),
                address,
            ),
        )
    };
    let (author, worker) = (start(&owner), start(&executor));
    author.connected(WAIT).await.unwrap();
    worker.connected(WAIT).await.unwrap();
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    owner.endpoint.publish_space(&author, space).await.unwrap();
    author.flush();
    worker.flush();
    sdk::join(&pki, &owner, &author, &executor, space).await;
    for member in [&owner, &executor] {
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    let pair = Pair {
        owner,
        executor,
        author,
        worker,
        space,
    };
    (pair, broker, options)
}

async fn boundary(backend: Backend, rollback: bool) {
    let Some(env) = Env::new(backend).await else {
        return;
    };
    let (pair, broker, options) = connected(&env).await;
    let space = pair.space;
    let journaled = async || {
        env.journal_head(common::Db::Evidence, Scope::Space(space))
            .await
            .position
    };
    let sink = NoAnswer(AtomicUsize::new(0));
    let request = pair.submit().await;
    let main = Stores::main(&env);
    let missing = if rollback {
        broker.stop().await;
        let snapshot = async |source: &str, name: &str| {
            match backend {
                Backend::Sqlite => {
                    rusqlite::Connection::open(env.path(source))
                        .unwrap()
                        .execute("VACUUM INTO ?1", [env.path(name).to_str().unwrap()])
                        .unwrap();
                }
                Backend::Postgres => {
                    env.pg
                        .as_ref()
                        .unwrap()
                        .execute(
                            "postgres",
                            &format!("CREATE DATABASE {name} TEMPLATE {source}"),
                        )
                        .await;
                }
            }
            name.to_owned()
        };
        let complete = Stores {
            primary: snapshot(&main.primary, "before_complete").await,
            ..main.clone()
        };
        let missing = Stores {
            primary: snapshot(&main.primary, "before_gap").await,
            evidence: snapshot(&main.evidence, "without_attempt").await,
            ..main.clone()
        };
        let broker = env.start(options.clone()).await;
        pair.reads_the_journal().await;
        pair.worker.connected(WAIT).await.unwrap();
        pair.execute(request, &sink).await;
        broker.stop().await;

        let recovered = env
            .start_with(&complete, env.seed, options.clone(), None)
            .await;
        assert_eq!(recovered.mode, rtk_broker::ServingMode::Serving);
        assert!(recovered.report.evidence_gaps.is_empty());
        pair.reads_the_journal().await;
        assert!(
            pair.owner
                .endpoint
                .unknown_effects(Some(space))
                .await
                .unwrap()
                .effects
                .iter()
                .any(|e| e.request == request)
        );
        recovered.stop().await;
        missing
    } else {
        pair.execute(request, &sink).await;
        broker.stop().await;
        main.clone()
    };
    assert_eq!(sink.0.load(Ordering::SeqCst), 1);
    let restored = env
        .start_with(
            &missing,
            env.seed,
            Start {
                restored: true,
                ..options.clone()
            },
            None,
        )
        .await;
    let marked = &restored.report.evidence_gaps;
    assert!(
        marked.iter().any(|(_, gap)| gap.request_id == request),
        "{marked:?}"
    );
    restored.stop().await;
    // The operator recovers the actual journal. The request's mark survives.
    let repaired = Stores {
        evidence: main.evidence,
        ..missing
    };
    let broker = env.start_with(&repaired, env.seed, options, None).await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);

    pair.reads_the_journal().await;
    let before = journaled().await;
    let settled = pair.settles(request).await;
    assert!(
        matches!(settled, Err(SdkError::CeremonyRequired(_))),
        "{settled:?}"
    );
    assert_eq!(journaled().await, before, "nothing was recorded");

    let retried = EffectRunner::new(pair.executor.endpoint.clone())
        .run(&pair.worker, space, request, &sink)
        .await;
    assert!(
        matches!(
            retried,
            Ok(EffectOutcome::OutcomeUnknown { .. })
                | Err(SdkError::Outcome(
                    rtk_types::Outcome::BrokerRecordRegressed
                        | rtk_types::Outcome::OutcomeUnknown { .. }
                        | rtk_types::Outcome::Fenced
                ))
        ),
        "{retried:?}"
    );
    assert_eq!(sink.0.load(Ordering::SeqCst), 1);
    if !rollback {
        // An unrelated effect on the intact primary still settles normally.
        let later = pair.submit().await;
        pair.execute(later, &sink).await;
        pair.settles(later).await.unwrap();
        assert!(journaled().await > before);
    }

    pair.author.close().await;
    pair.worker.close().await;
    broker.stop().await;
}

/// The name of a mount namespace this test was started in, set by its first run.
const OUTER: &str = "RTK_TEST_PARENT_MNT";

/// What fills a volume until it is dropped.
struct Ballast(std::path::PathBuf);
impl Ballast {
    fn fill(volume: &std::path::Path) -> Self {
        let ballast = Self(volume.join("ballast"));
        let mut file = std::fs::File::create(&ballast.0).unwrap();
        let full = std::io::copy(&mut std::io::repeat(0), &mut file).unwrap_err();
        assert_eq!(full.kind(), std::io::ErrorKind::StorageFull);
        ballast
    }
}
impl Drop for Ballast {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).unwrap();
    }
}

/// §10.3, §15.4. The volume with the broker's stores and journals has no room left. An executor
/// whose attempt cannot be recorded does not act, a message that cannot be kept is refused to its
/// sender's face, and once there is room the same broker goes on: the effect happens once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_volume_stops_an_effect_before_it_happens() {
    let namespace = std::fs::read_link("/proc/self/ns/mnt").unwrap();
    let Some(outer) = std::env::var_os(OUTER) else {
        // Only a mount namespace of its own lets a test without rights have a volume of its own.
        let scratch = tempfile::tempdir().unwrap();
        let status = std::process::Command::new("unshare")
            .args(["--map-root-user", "--mount", "--propagation", "private"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .arg("--nocapture")
            .env(OUTER, namespace)
            .env("TMPDIR", scratch.path())
            .env("RTK_TEST_PASSED", scratch.path().join("passed"))
            .status()
            .unwrap();
        assert!(status.success() && scratch.path().join("passed").exists());
        return;
    };
    assert_ne!(namespace, std::path::Path::new(&outer));
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let volume = env.dir.path();
    let mounted = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=128m,mode=0700", "small"])
        .arg(volume)
        .status()
        .unwrap();
    assert!(mounted.success());

    let (pair, broker, options) = connected(&env).await;
    let space = pair.space;
    let journaled = async || {
        env.journal_head(common::Db::Evidence, Scope::Space(space))
            .await
            .position
    };
    let sink = NoAnswer(AtomicUsize::new(0));
    let request = pair.submit().await;
    let runner = EffectRunner::new(pair.executor.endpoint.clone());
    runner
        .claim(&pair.worker, space, request, Generation(1))
        .await
        .unwrap();
    let before = journaled().await;
    let owner = &pair.owner.endpoint;
    let thread = owner.space_info(space).await.unwrap().main_thread;
    let say = async |text: &str| {
        let sent = owner.send_text(space, thread, text.into()).await;
        pair.author.wait_accepted(sent.unwrap(), WAIT).await
    };

    let ballast = Ballast::fill(volume);
    let run = async || runner.run(&pair.worker, space, request, &sink).await;
    let refused = run().await;
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(sink.0.load(Ordering::SeqCst), 0, "acted without a record");
    let unkept = say("no room for this").await;
    assert!(unkept.is_err(), "{unkept:?}");
    drop(ballast);
    assert_eq!(journaled().await, before, "a refused attempt was recorded");

    let outcome = tokio::time::timeout(WAIT, async {
        loop {
            match run().await {
                Ok(outcome) => break outcome,
                Err(_) => assert_eq!(sink.0.load(Ordering::SeqCst), 0),
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the broker goes on when there is room");
    assert_eq!(outcome, EffectOutcome::OutcomeUnknown { reason: None });
    assert_eq!(sink.0.load(Ordering::SeqCst), 1);
    let kept = say("room again").await.unwrap();
    let recorded = journaled().await;
    assert!(recorded > before);

    // What was acknowledged on that volume is there after a restart, and nothing else is.
    broker.stop().await;
    let broker = env.start(options).await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    assert!(broker.report.closed_spaces.is_empty());
    pair.reads_the_journal().await;
    pair.worker.connected(WAIT).await.unwrap();
    assert_eq!(journaled().await, recorded);
    let again = run().await.unwrap();
    assert_eq!(again, EffectOutcome::OutcomeUnknown { reason: None });
    assert_eq!(sink.0.load(Ordering::SeqCst), 1, "the effect ran twice");
    let executor = &pair.executor.endpoint;
    sdk::eventually(executor, || async {
        let inbox = executor.inbox().await.unwrap();
        inbox.iter().any(|entry| entry.message.seq == kept)
    })
    .await;

    pair.author.close().await;
    pair.worker.close().await;
    broker.stop().await;
    std::fs::write(std::env::var_os("RTK_TEST_PASSED").unwrap(), "").unwrap();
}
