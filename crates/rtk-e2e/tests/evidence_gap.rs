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
use rtk_store::JournalStore;
use rtk_types::{DurationMs, Generation, RequestId, SpaceId, WakeLevel};

/// An outside system whose answer never says whether it acted.
struct NoAnswer;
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
    async fn unknown_effect(&self) -> RequestId {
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
        let runner = EffectRunner::new(self.executor.endpoint.clone());
        runner
            .claim(&self.worker, self.space, request, Generation(1))
            .await
            .unwrap();
        let outcome = runner
            .run(&self.worker, self.space, request, &NoAnswer)
            .await
            .unwrap();
        assert_eq!(outcome, EffectOutcome::OutcomeUnknown { reason: None });
        let reconciler = EffectRunner::new(owner.clone());
        sdk::eventually(owner, || async {
            let known = reconciler.known_attempts(self.space, request).await;
            known.unwrap().len() == 1
        })
        .await;
        request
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
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (pki, anchor) = pki::broker_pki(&env);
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
    let journaled = async || {
        rtk_store::SqliteJournalStore::open(env.path(&Stores::main(&env).evidence))
            .unwrap()
            .head(Scope::Space(space))
            .await
            .unwrap()
            .position
    };
    let request = pair.unknown_effect().await;
    broker.stop().await;

    let restored = env
        .start(Start {
            restored: true,
            ..options.clone()
        })
        .await;
    let marked = &restored.report.evidence_gaps;
    assert!(
        marked.iter().any(|(_, gap)| gap.request_id == request),
        "{marked:?}"
    );
    restored.stop().await;
    let broker = env.start(options).await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);

    pair.reads_the_journal().await;
    let before = journaled().await;
    let settled = pair.settles(request).await;
    assert!(
        matches!(settled, Err(SdkError::CeremonyRequired(_))),
        "{settled:?}"
    );
    assert_eq!(journaled().await, before, "nothing was recorded");

    // Nothing but the mark stood in its way: what is attempted now has no gap.
    let later = pair.unknown_effect().await;
    pair.settles(later).await.unwrap();
    assert!(journaled().await > before);

    pair.author.close().await;
    pair.worker.close().await;
    broker.stop().await;
}
