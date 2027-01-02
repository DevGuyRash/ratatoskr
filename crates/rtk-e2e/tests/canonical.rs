//! PRD §21.3 with the secret where it belongs: the shipped `rtkd`, `rtkd custodian` and `rtk-broker`,
//! two people's computers, and a destination that counts what reaches it.
//!
//! A's custodian holds the credential and gives B's a slice of its uses. B asks for an E2 effect that
//! needs the credential, and A crashes at each persistence boundary of it. The broker crashes inside a
//! revocation and, where the effect can have happened, goes on from an older backup beside its
//! complete journals. B takes the claim over and finishes with its own copy and its own slice.
//!
//! Two cases lose the evidence journal with the restore. The broker then names the gap, B may not
//! act, and no use is spent.
//!
//! Two cases have a server that lies (§18.5). It keeps what happened for A and gives B a copy of
//! itself from before A's attempt, in which nobody was revoked either. Neither person can see that
//! alone. When B's device is shown what A's was, it stops and holds the server's own signatures
//! under both histories.
//!
//! The E1 and E3 effects, and what settles a gap, run through the same programs in
//! `extensions::whole_journey`.
//!
//! Each case writes `canonical-<case>.json` to the target directory: every step it has to show, with
//! "passed" only for those it reached and got through. A case that stops leaves the rest "not run".
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/join.rs"]
mod join;
#[path = "../examples/release-records.rs"]
#[allow(dead_code)]
mod release_records;
#[path = "support/revocation.rs"]
mod revocation;
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
#[allow(dead_code)]
#[path = "support/journey_storage.rs"]
mod storage;
mod support;

use common::{Backend, Binding, Client, Env, Stores};
use rtk_api::{dto::*, ops};
use rtk_proto::Scope;
use rtk_testkit::{
    ExternalFake, ExternalMode, ExternalRequest,
    canary::{Canary, CanaryScanner},
};
use rtk_types::{
    CustodianClass, DurationMs, EffectClass, Generation, OpClass, PrincipalId, RequestId,
    SecretHandleId, SpaceId, ThreadId, Timestamp,
};
use rtk_wasm::{Capability, OperationDescriptor, SecretRequest, Side};
use secret::Fixture;
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::SocketAddr, path::Path, time::Duration};
use support::{Process, WAIT, completed};

const FEATURES: &[&str] = &["adapter-reference"];
const USE: &str = "bound:acme-http:set_enabled";
const OPERATION: &str = "test.shop.enable";
const NAMESPACE: &str = "test.shop";
/// The uses A may make of the credential, and how many of them become B's.
const USES: u64 = 4;
const GIVEN: u64 = 2;

/// What a case has to show, in order.
const SEPARATE: &str = "both custodians are SC-2 for a proven build";
const RELAYED: &str = "B's custodian got the value and a slice from A's";
const CRASHED: &str = "A crashed at the boundary";
const REVOKED: &str = "the revocation survived a broker crash on either side of its append";
const RESTORED: &str = "the broker went on from the older backup beside complete journals";
const GAP: &str =
    "the broker went on from the older backup without the later evidence and named the gap";
const SPLIT: &str = "the server went on with two histories and showed each person one";
const MET: &str =
    "B's device was shown the other history, stopped, and holds the server's signatures under both";
const TAKEN_OVER: &str = "B took the claim over and finished";
const HANDED_ON: &str = "B took the claim over, may not act, and hands the unknown outcome on";
const PROJECTED: &str =
    "the answer to the use is the adapter's one field, though the shop sent back the credential";
const ONCE: &str = "the effect happened once, or its repeat is reported";
const SAME_KEY: &str = "both executors named the effect by one key";
const CONSERVED: &str = "every use was paid for, and the slices together are the original count";
const NO_LEAK: &str = "the value is in no memory, file, log or answer outside a custodian";
const EXPLAINED: &str = "explain accounts for the attempts and the outcome";

/// What is written of a case, also when it stops half way.
struct Steps {
    case: String,
    steps: Vec<(&'static str, bool)>,
}
impl Steps {
    fn new(case: &str, steps: &[&'static str]) -> Self {
        let steps = steps.iter().map(|step| (*step, false)).collect();
        let case = case.to_owned();
        Self { case, steps }
    }
    fn passed(&mut self, step: &str) {
        eprintln!("{}: {step}", self.case);
        let next = self.steps.iter_mut().find(|(_, passed)| !passed);
        let (name, passed) = next.expect("a step that is still to be shown");
        assert_eq!(*name, step, "the steps come in order");
        *passed = true;
    }
    fn finish(&self) {
        let open: Vec<_> = self.steps.iter().filter(|(_, passed)| !passed).collect();
        assert!(open.is_empty(), "not run: {open:?}");
    }
}
impl Drop for Steps {
    fn drop(&mut self) {
        let steps: Vec<_> = self
            .steps
            .iter()
            .map(|(step, passed)| json!({"step": step, "result": if *passed { "passed" } else { "not run" }}))
            .collect();
        let report = json!({"case": self.case, "steps": steps});
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
        let file = target.join(format!("canonical-{}.json", self.case));
        if let Err(error) = std::fs::write(&file, report.to_string()) {
            eprintln!("{}: {error}", file.display());
        }
    }
}

/// What goes wrong beside the crashes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The shop ignores idempotency keys and answers no lookup.
    ForgetsKeys,
    /// The restore loses the evidence journal as well.
    EvidenceLost,
    /// The server tells A and B different histories.
    TwoHistories,
}

macro_rules! cases {
    ($($name:ident, $backend:ident, $pb:literal, $fault:ident);+ $(;)?) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            Box::pin(journey(stringify!($name), Backend::$backend, $pb, Fault::$fault)).await;
        }
    )+};
}
cases! {
    sqlite_pb1, Sqlite, 1, None;
    sqlite_pb2, Sqlite, 2, None;
    sqlite_pb3, Sqlite, 3, None;
    sqlite_pb4, Sqlite, 4, None;
    sqlite_pb5, Sqlite, 5, None;
    postgres_pb1, Postgres, 1, None;
    postgres_pb2, Postgres, 2, None;
    postgres_pb3, Postgres, 3, None;
    postgres_pb4, Postgres, 4, None;
    postgres_pb5, Postgres, 5, None;
    sqlite_pb3_forgets_keys, Sqlite, 3, ForgetsKeys;
    postgres_pb3_forgets_keys, Postgres, 3, ForgetsKeys;
    sqlite_pb4_evidence_lost, Sqlite, 4, EvidenceLost;
    postgres_pb4_evidence_lost, Postgres, 4, EvidenceLost;
    sqlite_pb3_two_histories, Sqlite, 3, TwoHistories;
    postgres_pb3_two_histories, Postgres, 3, TwoHistories;
}

async fn until(what: &str, mut ready: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !ready().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out: {what}"));
}

async fn journey(case: &str, backend: Backend, pb: u8, fault: Fault) {
    let keeps_keys = fault != Fault::ForgetsKeys;
    let lost = fault == Fault::EvidenceLost;
    let split = fault == Fault::TwoHistories;
    // Before the call there is nothing that an older backup could forget.
    let restores = pb >= 3 && !split;
    let mut shown = vec![SEPARATE, RELAYED, CRASHED, REVOKED];
    if split {
        shown.push(SPLIT);
    }
    if restores {
        shown.push(if lost { GAP } else { RESTORED });
    }
    shown.extend(if lost {
        [HANDED_ON, ONCE, SAME_KEY].as_slice()
    } else {
        [TAKEN_OVER, PROJECTED, ONCE, SAME_KEY].as_slice()
    });
    shown.extend([CONSERVED, EXPLAINED]);
    if split {
        shown.push(MET);
    }
    shown.push(NO_LEAK);
    let mut steps = Steps::new(case, &shown);

    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let journals = storage::Journals::start(&env).await;
    let canaries = [
        Canary::generate(&mut rand_core::OsRng),
        Canary::generate(&mut rand_core::OsRng),
    ];
    let mut people = Fixture::people(
        env,
        &canaries.each_ref().map(std::slice::from_ref),
        FEATURES,
        &|path| journals.configure(path),
    )
    .await;
    let mut b = people.pop().unwrap();
    let mut a = people.pop().unwrap();
    let address: SocketAddr = {
        let host = a.remote.strip_prefix("wss://").unwrap();
        host.strip_suffix("/v1/ws").unwrap().parse().unwrap()
    };
    let canary = &canaries[0];
    let scanner = CanaryScanner::new([Canary::new(canary.value()).unwrap()]).unwrap();
    let shop = ExternalFake::start(
        &a.env.ca,
        if keeps_keys {
            ExternalMode::Conforming {
                retention: Duration::from_secs(30 * 86400),
            }
        } else {
            ExternalMode::NonConforming
        },
    )
    .await;
    shop.require_bearer(canary.value());

    // ---- Two ordinary installs whose release came with the signers' record ----
    let desk_home = rtk_testkit::private_tempdir().unwrap();
    let desk = release_records::Desk::open(desk_home.path()).unwrap();
    let ca = a.env.ca.cert_der().to_vec();
    for person in [&mut a, &mut b] {
        drop(person.daemon.process.take());
        proved(person, &desk);
        reaches(person, &shop, &ca);
        accepts_work(person).await;
        person.restart(None).await;
        // The first key was made before the build was proven, so another one takes its place.
        let rotated = rtk(person, &["custodian", "rotate"]).await;
        assert_eq!(rotated["status"], "completed", "{rotated}");
        let mut last = None;
        until("SC-2", async || {
            let observed = status(person).await;
            if observed.classes.custodian == CustodianClass::Sc2 {
                return true;
            }
            let reason = (observed.classes.s2_guidance, observed.secrets_unavailable);
            if last.as_ref() != Some(&reason) {
                eprintln!("waiting for SC-2 on {}: {reason:?}", person.up.principal);
                last = Some(reason);
            }
            false
        })
        .await;
    }
    steps.passed(SEPARATE);

    // ---- A's custodian relays the credential and a slice to B's ----
    let space = join::space(&a.daemon, rtk_types::Confidentiality::Sealed, vec![]).await;
    join::admit(&a.daemon, &b.daemon, space).await;
    let (a_id, b_id) = (a.up.principal, b.up.principal);
    confers(
        &mut a,
        space,
        &[
            (a_id, &["secret:create", "secret:share", "secret:use"]),
            (b_id, &["secret:use"]),
        ],
    )
    .await;
    let handle = imports(&a, canary, space, b_id, &shop).await;
    until("the relay reaches B's custodian", || async {
        let relay = RelayInput {
            handle,
            to: rtk_proto::RelayTarget::Principal(b_id),
            uses: Some(GIVEN as u32),
            narrowing: None,
            request_id: RequestId::from_bytes([31; 16]),
        };
        let relayed = a
            .daemon
            .call::<ops::SecretRelay>(&SecretRelayRequest { relay })
            .await;
        matches!(relayed.reply, Reply::Completed { .. })
            && remaining(&b, handle).await == Some(GIVEN)
    })
    .await;
    assert_eq!(remaining(&a, handle).await, Some(USES - GIVEN));
    steps.passed(RELAYED);

    // ---- The same module on both, which can ask for that use and see its projection alone ----
    for person in [&mut a, &mut b] {
        drop(person.daemon.process.take());
        installs(person, handle, &shop, &ca);
        person.restart(None).await;
    }
    for principal in [a_id, b_id] {
        let rights = [
            "test:run",
            "ext:install",
            "ext:grant:secret-use",
            "ext:grant:output",
        ];
        let authorize = ExtensionAuthorizeRequest {
            space,
            principal,
            rights: rights.iter().map(|right| right.parse().unwrap()).collect(),
        };
        completed(a.daemon.call::<ops::ExtAuthorize>(&authorize).await);
    }
    let thread = main_thread(&b, space).await;
    let request = submits(&b, space, thread).await;
    let on_a = install(&a, space).await;
    let given = grants(&b, space, thread, &on_a, request, handle, 40).await;
    for id in [request].iter().chain(&given) {
        until("A reads the request and its grants", || async {
            readable(&a, space, *id).await
        })
        .await;
    }

    // ---- The broker is backed up, and A crashes ----
    a.restart(Some(&format!("executor.pb{pb}=crash"))).await;
    let expires = claims(&a, &b, space, request, 1).await;
    drop(b.daemon.process.take());
    drop(a.broker.take());
    let backup = storage::backup(&a.env, address).await;
    let prior = evidence_position(&a.env, space).await;
    let earlier = journals.evidence(space);
    let before = split.then(|| journals.copy());
    let broker = storage::restart(&a.env, address, None, false, "Serving").await;
    until("A is connected again", || async { connected(&a).await }).await;
    crashes(&mut a, space, request, given, pb).await;
    let (by_a, sent_by_a) = (shop.counts().performed, shop.counts().requests);
    assert_eq!(by_a, u64::from(pb >= 3), "what A reached at PB{pb}");
    steps.passed(CRASHED);

    // ---- The broker crashes while it revokes, and is restored from before A's attempt ----
    drop(broker);
    let phone = revocation::revoke(&a.env, address).await;
    let mut broker = storage::restart(&a.env, address, None, false, "Serving").await;
    revocation::denied(&a.env, address, &phone).await;
    steps.passed(REVOKED);
    if restores {
        journals.wait_for_heads(space, phone.principal, prior).await;
        drop(broker);
        storage::restore(&a.env, &backup);
        let complete = journals.evidence(space);
        if lost {
            journals.replace_evidence(earlier);
        }
        let mode = if lost { "FailClosed" } else { "Serving" };
        broker = storage::restart(&a.env, address, None, true, mode).await;
        revocation::denied(&a.env, address, &phone).await;
        if lost {
            let named = format!(
                "evidence-gap space={space} request={request} outcome=outcome-unknown: evidence-gap"
            );
            until("the broker names the lost attempt's request", || async {
                String::from_utf8_lossy(&broker.stdout())
                    .lines()
                    .any(|line| line == named)
            })
            .await;
            // Nobody can claim anything until the operator found the missing objects (§19). Finding
            // them does not take the gap back.
            drop(broker);
            journals.replace_evidence(complete);
            broker = storage::restart(&a.env, address, None, false, "Serving").await;
            revocation::denied(&a.env, address, &phone).await;
        }
        steps.passed(if lost { GAP } else { RESTORED });
    }

    // ---- The server goes on twice: for A as it is, and for B as it was before A's attempt ----
    let mut twin = None;
    if let Some(before) = before {
        let copy = journals.twin(&a.env, &backup, before).await;
        let phone = Client::establish(copy.address, &a.env.ca, &phone, Binding::Exporter).await;
        assert!(phone.is_ok(), "the copy hides the revocation");
        sent_to(&mut b, copy.address);
        twin = Some(copy);
        steps.passed(SPLIT);
    }

    // ---- B takes over, with its own copy and slice ----
    b.restart(None).await;
    until("A's lease expires", || async {
        rtk_env::Clock::now(&rtk_env::SystemClock) >= expires
    })
    .await;
    claims(&b, &b, space, request, 2).await;
    let on_b = install(&b, space).await;
    let input = ExtensionInvokeRequest {
        space,
        request,
        grants: grants(&b, space, thread, &on_b, request, handle, 50).await,
    };
    let finished = b.daemon.call::<ops::ExtInvoke>(&input).await;
    let mut answers = vec![serde_json::to_vec(&finished.reply).unwrap()];
    let mut reported = 0;
    if lost {
        let gap = rtk_types::Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap),
        };
        assert_eq!(finished.reply.outcome(), Some(&gap), "{finished:?}");
        let asked = SecurityQuestion::OutcomeUnknown { space: Some(space) };
        let inbox = completed(b.daemon.call::<ops::SecurityAnswer>(&asked).await);
        answers.push(serde_json::to_vec(&inbox).unwrap());
        let rtk_labels::TypedAnswer::OutcomeUnknown(inbox) = inbox.answer() else {
            panic!("no list of unknown outcomes")
        };
        let mut unknown = inbox.effects.iter();
        let unknown = unknown.find(|effect| effect.request == request).unwrap();
        assert!(unknown.evidence_gap, "{unknown:?}");
        steps.passed(HANDED_ON);
    } else {
        until("the requester has the result", async || {
            let asked = RequestRef { space, request };
            let detail = completed(b.daemon.call::<ops::RequestGet>(&asked).await);
            let Some(ReadableMessage::Readable { message }) = detail.result else {
                return false;
            };
            let Some(MessageContent::Result {
                status,
                possible_duplicates,
                ..
            }) = message.content
            else {
                panic!("not a result")
            };
            assert_eq!(status, rtk_proto::ResultStatus::Completed, "{finished:?}");
            reported = possible_duplicates;
            true
        })
        .await;
        steps.passed(TAKEN_OVER);

        // ---- What the use gave back ----
        let Reply::Completed { result } = &finished.reply else {
            panic!("{finished:?}")
        };
        let given: Vec<_> = result
            .output
            .iter()
            .map(|output| serde_json::from_slice::<Value>(&output.bytes).unwrap())
            .collect();
        // What a use returned is known only to whoever made it. A lookup shows that it happened.
        if shop.counts().requests > sent_by_a {
            assert_eq!(given, [json!({"applied": true})], "{finished:?}");
        } else {
            assert!(given.iter().all(Value::is_null), "{finished:?}");
        }
        steps.passed(PROJECTED);
    }

    // ---- What the destination saw ----
    let counts = shop.counts();
    if keeps_keys {
        assert_eq!((counts.performed, counts.duplicates), (1, 0), "{counts:?}");
    } else {
        assert_eq!(counts.performed, 1 + counts.duplicates, "{counts:?}");
        assert_eq!(
            counts.duplicates, 1,
            "a shop that forgets its keys acts twice"
        );
        assert!(
            reported >= counts.duplicates,
            "{reported} reported, {counts:?}"
        );
    }
    steps.passed(ONCE);
    let requests = shop.requests();
    let keys: BTreeSet<_> = requests
        .iter()
        .map(|request| match request {
            ExternalRequest::Lookup(key) | ExternalRequest::Send(Some(key)) => key.as_str(),
            ExternalRequest::Send(None) => panic!("an E2 call without its key"),
        })
        .collect();
    assert_eq!(keys.len(), 1, "{requests:?}");
    if lost {
        assert_eq!(counts.requests, sent_by_a, "B sent nothing");
    }
    // Nothing tells B of a call that the server hides, so the key alone keeps it from a repeat.
    if pb == 3 && !split {
        assert!(
            counts.lookups > 0,
            "B asks what became of A's call before it makes one"
        );
    }
    steps.passed(SAME_KEY);

    // ---- A comes back. No use was free, none was paid twice ----
    a.restart(None).await;
    let (left_a, left_b) = (
        remaining(&a, handle).await.unwrap(),
        remaining(&b, handle).await.unwrap(),
    );
    assert_eq!(left_a, USES - GIVEN - by_a, "A's slice");
    if lost {
        assert_eq!(left_b, GIVEN, "B's slice");
    }
    assert_eq!(left_a + left_b + counts.requests, USES, "{counts:?}");
    steps.passed(CONSERVED);
    if split {
        let seen = detail(&a, space, request).await.unwrap();
        let held = seen
            .claim
            .expect("the original server still shows A's claim");
        assert_eq!((held.device, held.generation), (a.up.device, Generation(1)));
        assert!(seen.result.is_none(), "A hears nothing of B's result");
    }

    let args = json!({"target": ExplainTarget::Request(request), "diagram": false}).to_string();
    let (status, explained) = b.daemon.cli(&["explain", "--args", &args], None).await;
    assert!(status.success(), "{explained}");
    answers.push(explained.to_string().into_bytes());
    let explained: ExplainResult = completed(serde_json::from_value(explained).unwrap());
    let attempts: Vec<_> = explained
        .attempts
        .iter()
        .map(|attempt| attempt.record.decode().unwrap())
        .collect();
    assert!(!attempts.is_empty());
    assert!(attempts.iter().all(|attempt| attempt.request_id == request
        && attempt.effect_class == EffectClass::E2));
    if split {
        let own = |attempt: &rtk_proto::AttemptRecord| attempt.executor == b.up.device;
        assert!(attempts.iter().all(own), "the server hides A's attempt");
    } else if pb >= 2 {
        assert_eq!(
            attempts[0].executor, a.up.device,
            "A's attempt outlived the restore"
        );
    }
    let done = |outcome: &Rce<_>| -> bool {
        let outcome: rtk_proto::OutcomeRecord = outcome.decode().unwrap();
        outcome.status == rtk_proto::OutcomeStatus::Done
    };
    assert!(explained.outcomes.iter().any(done), "{explained:?}");
    if lost {
        assert_eq!(attempts.len(), 1, "A's attempt alone");
        let unknown = |denial: &DenialTrace| {
            matches!(denial.outcome, rtk_types::Outcome::OutcomeUnknown { .. })
        };
        assert!(explained.denials.iter().any(unknown), "{explained:?}");
    }
    steps.passed(EXPLAINED);

    if let Some(twin) = twin {
        drop(b.daemon.process.take());
        drop(twin);
        meets(&a, &mut b, address, space).await;
        let kept = detail(&b, space, request).await.unwrap();
        assert!(kept.result.is_some(), "B can still read what it did");
        steps.passed(MET);
    }

    // ---- The value ----
    for person in [&a, &b] {
        secret::scan_endpoint(&scanner, person.daemon.process.as_ref().unwrap().child.id());
    }
    for answer in &answers {
        assert!(scanner.scan(answer).is_empty(), "in an answer");
    }
    drop(broker);
    drop((a.daemon.process.take(), b.daemon.process.take()));
    for directory in [
        a.daemon.state.path(),
        b.daemon.state.path(),
        a.env.dir.path(),
    ] {
        let found = scanner.scan_dir(directory).unwrap();
        assert!(found.is_empty(), "{found:?}");
    }
    steps.passed(NO_LEAK);
    steps.finish();
}

/// The signers' record for the build this person runs (§17.5 "Linux, user install").
fn proved(person: &Fixture, desk: &release_records::Desk) {
    let state = person.daemon.state.path();
    drop(rtk_kt::ReleaseChannel::open(state.join("release.db"), desk.trust().unwrap()).unwrap());
    let record = desk
        .conformance(rtk_sdk::installation::BuildConformance {
            sha256: rtk_crypto::sha256(&std::fs::read(&person.binary).unwrap()),
            constructions: [rtk_custodian::CONFINEMENT.to_owned()].into(),
            cell_init: None,
            proof: [0; 32],
            issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
        })
        .unwrap();
    support::private(
        &state.join("conformance.rce"),
        &rtk_codec::to_vec(&record).unwrap(),
    );
}

/// The custodian of this person may call the shop.
fn reaches(person: &Fixture, shop: &ExternalFake, ca: &[u8]) {
    let file = person.daemon.state.path().join("custodian-network.rce");
    let mut network: rtkd_core::custody::NetworkProvision =
        rtk_codec::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    network.ca = ca.to_vec();
    network.destinations = vec![rtkd_core::custody::PinnedDestination {
        origin: shop.origin(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        spki: shop.spki(),
    }];
    std::fs::write(&file, rtk_codec::to_vec(&network).unwrap()).unwrap();
}

/// What this person's agents are asked runs without asking them again.
async fn accepts_work(person: &Fixture) {
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(person.daemon.state.path())
        .await
        .unwrap();
    let now = runtime.endpoint().now();
    let rule = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentDecision::Allow,
        None,
        rtk_proto::ConsentScope::Global,
        Some(now.saturating_add(DurationMs::from_days(1))),
        false,
        None,
        None,
    )
    .unwrap();
    let manifest = rtk_proto::ConsentManifest {
        principal: runtime.principal(),
        version: 1,
        base_version: None,
        rules: vec![rule],
        issued_at: now,
    };
    let endpoint = runtime.endpoint();
    endpoint
        .configure_consent(Some(manifest), None)
        .await
        .unwrap();
}

fn provision(person: &Fixture) -> rtkd_core::endpoint::RemoteBrokerProvision {
    let file = person.daemon.state.path().join("remote-broker.rce");
    rtk_codec::from_slice(&std::fs::read(file).unwrap()).unwrap()
}

/// The operator has this stopped person's connections end at the copy of the server at `address`.
fn sent_to(person: &mut Fixture, address: SocketAddr) {
    let mut provision = provision(person);
    provision.endpoint = format!("wss://{address}/v1/ws");
    person.daemon.provision_remote(&provision);
    person.remote = provision.endpoint;
}

/// B's stopped device is sent where A's is. It finds that the server signed two histories, stops,
/// and what it holds convicts the server before A.
async fn meets(a: &Fixture, b: &mut Fixture, address: SocketAddr, space: SpaceId) {
    let name = space.to_string();
    // The history A was shown gets longer than the one B read. A shorter one would look like a
    // server that was restored from a backup.
    for n in 0..30 {
        let text = format!("{n}: is anybody there?");
        let sent = rtk(a, &["send", "--space", &name, "--text", &text]).await;
        assert!(
            sent["status"] == "completed" || sent["outcome"] == "durably-queued",
            "{sent}"
        );
    }
    sent_to(b, address);
    b.daemon.restart().await;
    // This history has an older record of B's device too. Nothing goes on before B's human knows.
    if !connected(b).await {
        let step = json!({"step": "acknowledge-regression"}).to_string();
        let asked = rtk(b, &["space", "recover", "--args", &step]).await;
        assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
        let ask = json!({"proposal": asked["proposal_id"]}).to_string();
        let shown = rtk(b, &["proposal", "get", "--args", &ask]).await;
        let (_, confirmation) = b
            .phone
            .confirm(&b.binary, "confirm", &shown["result"].to_string());
        let taken = rtk(b, &["confirm", "--args", &confirmation]).await;
        assert_eq!(taken["outcome"], "durably-queued", "{taken}");
        until("B is connected again", || async { connected(b).await }).await;
    }

    let ask = json!({"space": space}).to_string();
    let recovery = ["space", "recovery", "--args", &ask];
    let mut found = Value::Null;
    until("B's device finds the contradiction", async || {
        found = rtk(b, &recovery).await["result"]["contradiction"].take();
        !found.is_null()
    })
    .await;
    assert_eq!(
        found["evidence"], "broker-signed-sequence-conflict",
        "{found}"
    );
    let key = provision(a).broker;
    let id = rtk_proto::BrokerId::from_key(&key);
    assert_eq!(found["fault"]["party"], "broker", "{found}");
    assert_eq!(
        found["fault"]["broker"],
        data_encoding::HEXLOWER.encode(id.as_bytes())
    );
    // A trusts nothing of this but the key of the server that A has pinned itself.
    let records: [Rce<rtk_proto::SignedAnnotation>; 2] =
        serde_json::from_value(found["server_records"].clone()).unwrap();
    let [one, other] = records.map(|record| record.decode().unwrap());
    let proof = rtk_kt::ContradictionEvidence::broker_sequences(&one, &other, &key).unwrap();
    assert_eq!(one.statement.space, space);
    assert_eq!(
        found["evidence_digest"],
        data_encoding::HEXLOWER.encode(&proof.digest().unwrap())
    );
    let said = rtk(b, &["send", "--space", &name, "--text", "stop"]).await;
    assert_eq!(said["outcome"], "policy-denied", "{said}");
    // Nothing that A's own device was shown conflicts, so it learns of this from B alone.
    let own = rtk(a, &recovery).await;
    assert_eq!(own["status"], "completed", "{own}");
    assert_eq!(own["result"]["contradiction"], Value::Null, "{own}");
}

async fn rtk(person: &Fixture, arguments: &[&str]) -> Value {
    person.daemon.cli(arguments, None).await.1["reply"].take()
}

async fn status(person: &Fixture) -> DaemonStatus {
    completed(person.daemon.call::<ops::DaemonStatus>(&Empty {}).await)
}

/// As `space`'s creator, give each of `members` these rights beside the ones they have.
async fn confers(owner: &mut Fixture, space: SpaceId, members: &[(PrincipalId, &[&str])]) {
    let (runtime, client) = owner.offline().await;
    client.refresh_authority().await.unwrap();
    let endpoint = runtime.endpoint();
    for (principal, more) in members {
        let mut rights = endpoint
            .authority_view(space, *principal)
            .await
            .unwrap()
            .rights;
        rights.extend(
            more.iter()
                .map(|right| rtk_policy::Right::new(*right).unwrap()),
        );
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights),
            ..Default::default()
        };
        let sent = endpoint
            .publish_authority(space, *principal, rules)
            .await
            .unwrap();
        client.flush();
        client.wait_accepted(sent, WAIT).await.unwrap();
    }
    owner.online(runtime, client).await;
}

/// A puts the credential, for itself alone, with leave to relay it once to `to`.
async fn imports(
    a: &Fixture,
    canary: &Canary,
    space: SpaceId,
    to: PrincipalId,
    shop: &ExternalFake,
) -> SecretHandleId {
    let (handle, proposal) = a
        .import_with(canary, |metadata| {
            metadata["space"] = json!(space);
            let policy = &mut metadata["policy"];
            policy["relay_to"] = json!([rtk_proto::RelayTarget::Principal(to)]);
            policy["max_relay_depth"] = 1.into();
            policy["budget"] = json!({
                "mode": "partitioned", "uses": USES,
                "slices": [{"recipient": a.up.principal, "size": USES}],
            });
            policy["contained_uses"] = json!([]);
            policy["bound_uses"] = json!([{
                "adapter": "acme-http", "operation": "set_enabled",
                "parameters": {"enabled": {"kind": "boolean"}},
                "charged": false, "twin": null,
                "destination": {
                    "kind": "origin", "origin": shop.origin(), "method": null, "path_prefix": null,
                },
                "rate": {"uses": 10, "per": 60_000},
            }]);
        })
        .await;
    let confirmation = a.confirm(&proposal).await;
    completed(a.daemon.call::<ops::Confirm>(&confirmation).await);
    handle
}

/// The uses this person's own custodian still has for the handle.
async fn remaining(person: &Fixture, handle: SecretHandleId) -> Option<u64> {
    let request = rtk_api::dto::SecretRequest { handle };
    match person.daemon.call::<ops::SecretGet>(&request).await.reply {
        Reply::Completed { result } => result.handle.decode().unwrap().budget_remaining(),
        Reply::Reported { .. } => None,
    }
}

/// Pin the module whose one operation asks for the use. Its signed manifest says that the shop
/// keeps an idempotency key and where it shows what became of one, which makes the operation E2.
fn installs(person: &Fixture, handle: SecretHandleId, shop: &ExternalFake, ca: &[u8]) {
    let ask = rtk_codec::to_vec(&SecretRequest {
        handle,
        use_name: USE.into(),
        parameters: json!({"parameters": {"enabled": true}})
            .to_string()
            .into_bytes(),
        response_limit: 4096,
    })
    .unwrap();
    let data: String = ask.iter().map(|byte| format!("\\{byte:02x}")).collect();
    let wasm = wat::parse_str(format!(
        r#"(module
          (import "rtk" "secret_use" (func $use (param i64 i64 i64) (result i64)))
          (import "rtk" "buffer_read" (func $read (param i64 i64 i64) (result i64)))
          (import "rtk" "emit" (func $emit (param i64 i64 i64) (result i64)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{data}")
          (func (export "run") (result i32) (local $n i64)
            (local.set $n (call $read
              (call $use (i64.const 0) (i64.const {}) (i64.const 0))
              (i64.const 8192) (i64.const 4096)))
            (drop (call $emit (i64.const 8192) (local.get $n) (i64.const 0)))
            (i32.const 0))
          (func (export "health_check") (result i32) i32.const 0))"#,
        ask.len()
    ))
    .unwrap();
    let use_name = USE.to_owned();
    let manifest = rtk_wasm::Manifest {
        namespace: NAMESPACE.into(),
        side: Side::Endpoint,
        capabilities: [
            Capability::SecretUse { handle, use_name },
            Capability::Output,
        ]
        .into(),
        kinds: Default::default(),
        operations: vec![OperationDescriptor {
            name: OPERATION.parse().unwrap(),
            export: "run".into(),
            arguments_schema: "{}".into(),
            required_rights: ["test:run".to_owned()].into(),
            op_class: OpClass::Act,
            effect_class: Some(EffectClass::E2),
            e3_stance: rtk_types::E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            external_retention: Some(DurationMs::from_days(30)),
            outcome_lookup: Some(shop.outcome_url("")),
            approval_required: false,
            human_ceremony: false,
            completion: Default::default(),
        }],
        state: None,
        reentrant: false,
        output_destinations: ["request-result".to_owned()].into(),
        log_destinations: Default::default(),
    };
    // One signer for both installations, as one shipper would have.
    let signer = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed(rtk_crypto::sha256(NAMESPACE.as_bytes())),
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    let mut budgets = rtk_wasm::Budgets::default();
    budgets.invocation.wall_clock = DurationMs::from_secs(20);
    let provision = rtkd_core::extension::EndpointProvision {
        signer: signer.verifying_key(),
        runtime: rtk_wasm::Runtime::Wasmi,
        budgets,
        packages: vec![rtkd_core::extension::PinnedPackage {
            pin: rtk_crypto::sha256(&wasm),
            package: rtk_wasm::ExtensionPackage::sign(manifest, wasm, &signer).unwrap(),
        }],
        network: rtkd_core::extension::NetworkProvision {
            ca: vec![ca.to_vec()],
            internal: [(shop.origin(), vec![std::net::Ipv4Addr::LOCALHOST.into()])].into(),
        },
    };
    let file = person.daemon.state.path().join("extensions.rce");
    support::private(&file, &rtk_codec::to_vec(&provision).unwrap());
}

async fn install(person: &Fixture, space: SpaceId) -> ExtensionInstallation {
    let namespace = NAMESPACE.into();
    let install = ExtensionInstallRequest { space, namespace };
    completed(person.daemon.call::<ops::ExtInstall>(&install).await)
}

async fn main_thread(person: &Fixture, space: SpaceId) -> ThreadId {
    let page = PageRequest {
        space: Some(space),
        ..Default::default()
    };
    completed(person.daemon.call::<ops::ThreadList>(&page).await).items[0].thread
}

fn soon() -> Timestamp {
    rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(15))
}

async fn submits(b: &Fixture, space: SpaceId, thread: ThreadId) -> RequestId {
    let input = json!({
        "space": space, "thread": thread, "request": RequestId::from_bytes([32; 16]),
        "operation": OPERATION, "args": {}, "deadline": soon(), "wake": "none", "targets": [],
        "idempotency_key": RequestId::from_bytes([33; 16]),
    });
    let input = serde_json::from_value(input).unwrap();
    completed(b.daemon.call::<ops::RequestSubmit>(&input).await).request
}

/// B lets this one invocation make the use and return its projection.
async fn grants(
    b: &Fixture,
    space: SpaceId,
    thread: ThreadId,
    installed: &ExtensionInstallation,
    request: RequestId,
    handle: SecretHandleId,
    tag: u8,
) -> Vec<RequestId> {
    let use_name = USE.to_owned();
    let mut given = Vec::new();
    for capability in [
        ExtensionCapability::Output,
        ExtensionCapability::SecretUse { handle, use_name },
    ] {
        let grant = ExtensionGrantRequest {
            space,
            thread,
            request: RequestId::from_bytes([tag + given.len() as u8; 16]),
            instance: installed.instance,
            generation: installed.generation,
            principal: b.up.principal,
            operation: OPERATION.into(),
            capability,
            invocation: Some(request),
            expires_at: soon(),
            capability_ref: None,
        };
        let granted = completed(b.daemon.call::<ops::ExtGrant>(&grant).await);
        given.push(granted.grant.request);
    }
    given
}

async fn detail(person: &Fixture, space: SpaceId, request: RequestId) -> Option<RequestDetail> {
    let asked = RequestRef { space, request };
    match person.daemon.call::<ops::RequestGet>(&asked).await.reply {
        Reply::Completed { result } => Some(result),
        Reply::Reported { .. } => None,
    }
}
async fn readable(person: &Fixture, space: SpaceId, request: RequestId) -> bool {
    detail(person, space, request)
        .await
        .is_some_and(|detail| matches!(detail.request, Some(ReadableMessage::Readable { .. })))
}

/// `by` claims the request, and `sees` has seen it.
async fn claims(
    by: &Fixture,
    sees: &Fixture,
    space: SpaceId,
    request: RequestId,
    generation: u64,
) -> Timestamp {
    let generation = Generation(generation);
    let claim = ClaimRequest {
        space,
        request,
        generation: Some(generation),
        lease: DurationMs::from_secs(30),
    };
    let claim = completed(by.daemon.call::<ops::Claim>(&claim).await);
    assert_eq!(
        (claim.executor, claim.generation),
        (by.up.principal, generation)
    );
    until("the claim is seen", || async {
        let seen = detail(sees, space, request)
            .await
            .and_then(|detail| detail.claim);
        seen.is_some_and(|seen| seen.generation == generation)
    })
    .await;
    claim.expires
}

async fn crashes(
    a: &mut Fixture,
    space: SpaceId,
    request: RequestId,
    grants: Vec<RequestId>,
    pb: u8,
) {
    let mut process = a.daemon.process.take().unwrap();
    let input = ExtensionInvokeRequest {
        space,
        request,
        grants,
    };
    let patience = Duration::from_secs(25);
    let reply = a
        .daemon
        .client
        .call::<ops::ExtInvoke>(&input, patience)
        .await;
    assert!(reply.is_err(), "A answered instead of crashing: {reply:?}");
    assert!(!process.wait().await.success());
    let log = process.stderr();
    let log = String::from_utf8_lossy(&log);
    let crash = format!("rtk failpoint executor.pb{pb}: crash");
    assert!(log.contains(&crash), "{log}");
}

/// How far the broker applied the space's evidence journal.
async fn evidence_position(env: &Env, space: SpaceId) -> u64 {
    let scope = rtk_codec::to_vec(&Scope::Space(space)).unwrap();
    let applied = env
        .query_count(
            common::Db::Primary,
            "SELECT position FROM journal_progress WHERE kind = 'evidence' AND scope = $1",
            &[common::SqlParam::Bytes(scope)],
        )
        .await;
    applied.try_into().unwrap()
}

async fn connected(person: &Fixture) -> bool {
    let up = UpRequest {
        broker: Some(person.remote.clone()),
        display_name: None,
    };
    let up = person.daemon.call::<ops::Up>(&up).await;
    matches!(up.reply, Reply::Completed { .. })
}
