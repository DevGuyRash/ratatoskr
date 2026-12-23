//! Two shipped `rtkd` of one org on a standalone broker, through their local APIs alone: a person
//! joins a space while a call runs in it, joins the call and is heard (PRD §6.14, §4.3, §7.7), and
//! a space that requires a recent verification holds what is written there while nobody answers
//! (§7.7, SEC-7.7-VERIFY-STATES).
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use rtk_api::{dto::*, ops};
use rtk_types::{
    Confidentiality, DeviceId, Discoverability, DurationMs, Outcome, PrincipalId, RequestId,
    SpaceId,
};
use std::time::Duration;
use support::{Daemon, Process, completed};

struct Pair {
    _env: Env,
    _broker: Process,
    remote: String,
    alice: Daemon,
    bob: Daemon,
    /// Who they are: Alice, then Bob.
    people: [(PrincipalId, DeviceId); 2],
    space: SpaceId,
}

async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(120), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

async fn up(daemon: &Daemon, remote: &str) -> UpResult {
    let request = UpRequest {
        broker: Some(remote.into()),
        display_name: None,
    };
    completed(daemon.call::<ops::Up>(&request).await)
}

/// Alice's and Bob's daemons, and a space of Alice's that anybody who knows its ID may ask to join.
async fn pair() -> Pair {
    let media = support::binary("rtk-calls", "rtk-calls-media").await;
    support::binary("rtk-calls", "rtk-forwarder").await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let config = format!(
        "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory={:?}\n",
        media.parent().unwrap()
    );
    let (mut daemons, broker, remote) = provisioned::team(&env, &[&config, &config]).await;
    let (bob, alice) = (daemons.pop().unwrap(), daemons.pop().unwrap());
    let people = [up(&alice, &remote).await, up(&bob, &remote).await];
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    let space = SpaceCreateRequest {
        name: "team".into(),
        template: "template.community".parse().unwrap(),
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Unlisted,
        required_capabilities: vec!["call.sframe".parse().unwrap()],
        retention: None,
        policy: Some(policy),
        profile: CryptoProfile::Standard,
        history_policy: HistoryPolicy::None,
        archive_custodians: vec![],
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let space = completed(alice.call::<ops::SpaceCreate>(&space).await).space;
    Pair {
        _env: env,
        _broker: broker,
        remote,
        alice,
        bob,
        people: people.map(|up| (up.principal, up.device)),
        space,
    }
}

impl Pair {
    /// Bob asks to join, Alice approves, and Bob's daemon is a member.
    async fn bob_joins(&self) {
        let ask = JoinRequest {
            space: self.space,
            note: "it is Bob".into(),
            introduction: None,
        };
        // The space takes requests once Alice's daemon has published the key they are sealed to.
        let request = std::cell::Cell::new(None);
        until("the space takes requests to join", || async {
            match self.bob.call::<ops::Join>(&ask).await.reply {
                Reply::Completed { result } => {
                    request.set(Some(result.request));
                    true
                }
                _ => false,
            }
        })
        .await;
        let request: RequestId = request.get().unwrap();
        let approval = JoinDecisionRequest {
            request,
            approve: true,
            proposal: None,
        };
        until("Alice's daemon has the request", || async {
            let reply = self.alice.call::<ops::JoinApprove>(&approval).await.reply;
            matches!(
                reply,
                Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
            )
        })
        .await;
        let asked = RequestRef {
            space: self.space,
            request,
        };
        until("Bob is admitted", || async {
            let progress = completed(self.bob.call::<ops::RequestGet>(&asked).await);
            assert_eq!(progress.status.outcome, None, "{progress:?}");
            progress.status.accepted
        })
        .await;
    }

    async fn view(&self, daemon: &Daemon) -> SpaceView {
        let request = SpaceRequest { space: self.space };
        completed(daemon.call::<ops::SpaceGet>(&request).await)
    }

    /// Alice's daemon seals `text`, or says why it does not.
    async fn alice_says(&self, text: &str, key: u8) -> Outcome {
        let message = MessageSendRequest {
            automatic: None,
            role_mentions: Vec::new(),
            space: self.space,
            thread: None,
            text: text.into(),
            idempotency_key: RequestId::from_bytes([key; 16]),
            reply_to: None,
            quote: None,
            mentions: vec![],
            refs: vec![],
            attachments: vec![],
            wake: rtk_types::WakeLevel::None,
            wake_targets: vec![],
            retention: None,
            burn: None,
            derivative_policy: None,
        };
        match self.alice.call::<ops::MessageSend>(&message).await.reply {
            Reply::Reported { outcome, .. } => outcome,
            reply => panic!("a message is queued: {reply:?}"),
        }
    }

    async fn bob_reads(&self, text: &str) {
        until(text, || async {
            let search = SearchRequest {
                space: Some(self.space),
                query: text.into(),
                page: PageRequest {
                    space: Some(self.space),
                    ..Default::default()
                },
            };
            let found = completed(self.bob.call::<ops::MessageSearch>(&search).await);
            found
                .items
                .iter()
                .any(|item| item.text.as_deref() == Some(text))
        })
        .await;
    }

    async fn may(&self, who: PrincipalId, operation: &str, daemon: &Daemon) -> bool {
        let request = AuthorityRequest {
            space: self.space,
            principal: who,
            operation: Some(operation.into()),
            thread: None,
        };
        let view = completed(daemon.call::<ops::AuthorityGet>(&request).await);
        view.decision.unwrap().allowed
    }
}

/// One 20 ms capture frame of a clearly audible 400 Hz tone.
fn tone() -> Vec<i16> {
    (0..960)
        .map(|i| (12000.0 * (std::f64::consts::TAU * 400.0 * f64::from(i) / 48000.0).sin()) as i16)
        .collect()
}
fn audible(frames: &[CallAudioFrame], from: DeviceId) -> bool {
    let energy = |frame: &CallAudioFrame| -> i64 {
        let squares = frame.samples.iter().map(|s| i64::from(*s).pow(2));
        squares.sum()
    };
    frames
        .iter()
        .any(|frame| frame.sender == from && energy(frame) > 960 * 1_000_000)
}
async fn heard(speaker: &Daemon, from: DeviceId, listener: &Daemon, call: &CallRequest) {
    until("the voice is heard", || async {
        let capture = CallAudioInput {
            announcement: call.announcement,
            samples: tone(),
        };
        speaker.call::<ops::CallAudioWrite>(&capture).await;
        let played = listener.call::<ops::CallAudioRead>(call).await.reply;
        matches!(played, Reply::Completed { result } if audible(&result.frames, from))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_admitted_during_a_call_finds_it_and_is_heard_in_it() {
    let pair = pair().await;
    let [(alice, alice_device), (bob, bob_device)] = pair.people;
    let role = |name: &str, holder: PrincipalId| {
        serde_json::json!({
            "space": pair.space,
            "role": name,
            "if_generation": 0,
            "rights": ["call:start", "call:join"],
            "constraints": [],
            "holders": [holder],
            "parents": [],
            "expires": null,
            "reason": "calls for the team",
        })
        .to_string()
    };
    let arguments = role("host", alice);
    let (status, reply) = pair
        .alice
        .cli(&["role", "create", "--args", &arguments], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Alice may call", || {
        pair.may(alice, "call:start", &pair.alice)
    })
    .await;
    let threads = PageRequest {
        space: Some(pair.space),
        ..Default::default()
    };
    let threads = completed(pair.alice.call::<ops::ThreadList>(&threads).await);
    let start = CallStartRequest {
        space: pair.space,
        thread: threads.items[0].thread,
        hidden_speaking: true,
        wake: Default::default(),
        wake_targets: vec![],
    };
    let started = completed(pair.alice.call::<ops::CallStart>(&start).await).call;
    let call = CallRequest {
        announcement: started.announcement,
    };
    completed(pair.alice.call::<ops::CallJoin>(&call).await);

    pair.bob_joins().await;
    // The state he was handed names the call and Alice's role. Nobody but Alice was there to hand
    // it to him or to confirm it, so her word is the state.
    let listed = PageRequest {
        space: Some(pair.space),
        ..Default::default()
    };
    let calls = completed(pair.bob.call::<ops::CallList>(&listed).await).items;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].announcement, call.announcement);
    assert_eq!(calls[0].participants, vec![alice_device]);
    assert!(pair.may(alice, "call:start", &pair.bob).await);
    assert_eq!(
        pair.view(&pair.bob).await.confirmation,
        SpaceConfirmation::Confirmed
    );
    let refused = pair.bob.call::<ops::CallJoin>(&call).await.reply;
    assert!(
        matches!(
            refused,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{refused:?}"
    );

    let arguments = role("guest", bob);
    let (status, reply) = pair
        .alice
        .cli(&["role", "create", "--args", &arguments], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Bob may join the call", || {
        pair.may(bob, "call:join", &pair.bob)
    })
    .await;
    completed(pair.bob.call::<ops::CallJoin>(&call).await);
    for daemon in [&pair.alice, &pair.bob] {
        until("both are connected", || async {
            let status = completed(daemon.call::<ops::CallMediaStatus>(&call).await);
            status.connected && status.call.participants.len() == 2
        })
        .await;
    }
    heard(&pair.alice, alice_device, &pair.bob, &call).await;
    heard(&pair.bob, bob_device, &pair.alice, &call).await;
    completed(pair.alice.call::<ops::CallEnd>(&call).await);
    until("the call is over for Bob", || async {
        let left = completed(pair.bob.call::<ops::CallList>(&listed).await);
        left.items.is_empty()
    })
    .await;

    // The space's policy issuer takes the right back from Bob alone; his role still names it (§12.2).
    let about = AuthorityRequest {
        space: pair.space,
        principal: bob,
        operation: None,
        thread: None,
    };
    let held = completed(pair.alice.call::<ops::AuthorityGet>(&about).await);
    let arguments = serde_json::json!({
        "space": pair.space,
        "principal": bob,
        "if_generation": held.policy_generation,
        "authority": { "withheld_rights": ["call:join"] },
    })
    .to_string();
    let (status, reply) = pair
        .alice
        .cli(&["authority", "set", "--args", &arguments], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Bob may join no call", || async {
        !pair.may(bob, "call:join", &pair.bob).await
    })
    .await;
    assert!(pair.may(bob, "send", &pair.bob).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn content_waits_for_a_recent_verification_and_leaves_with_it() {
    let mut pair = pair().await;
    pair.bob_joins().await;
    let minute = DurationMs::from_mins(1);
    let update = SpaceUpdateRequest {
        space: pair.space,
        if_generation: pair.view(&pair.alice).await.policy_generation,
        confidentiality: None,
        discoverability: None,
        retention: None,
        required_capabilities: None,
        policy: None,
        profile: None,
        history_policy: None,
        archive_custodians: None,
        witnesses: None,
        kt_max_staleness: None,
        verified_within: Some(VerifiedWithinPolicy::Within(minute)),
        register_writers: None,
    };
    completed(pair.alice.call::<ops::SpaceUpdate>(&update).await);
    // The daemons compare by themselves, and what waited for that leaves.
    pair.alice_says("while bob answers", 1).await;
    pair.bob_reads("while bob answers").await;
    let verification = pair.view(&pair.alice).await.verification;
    assert_eq!(verification.required_within, Some(minute));
    assert!(verification.verified_at.is_some());

    // Bob's daemon is gone for longer than the space allows.
    drop(pair.bob.process.take());
    until("the verification is too old", || async {
        pair.view(&pair.alice).await.verification.content_held
    })
    .await;
    assert_eq!(
        pair.alice_says("while bob is away", 2).await,
        Outcome::VerificationStale
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(pair.view(&pair.alice).await.verification.content_held);

    pair.bob.restart().await;
    up(&pair.bob, &pair.remote).await;
    pair.bob_reads("while bob is away").await;
}

/// A secret drop box in the pair's space for `creator`, by its URL.
async fn secret_box(pair: &Pair, daemon: &Daemon, creator: PrincipalId) -> String {
    let golden: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(pair.space);
    metadata["recipients"] = serde_json::json!([creator]);
    metadata["display_name"] = "deposited credential".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = 0.into();
    metadata["declared_entropy_bits"] = 256.into();
    metadata["policy"]["budget"] = serde_json::json!({
        "mode": "partitioned", "uses": 2, "slices": [{"recipient": creator, "size": 2}],
    });
    metadata["policy"]["expiry"] = serde_json::json!(now.saturating_add(DurationMs::from_hours(1)));
    let request = LinkCreateRequest {
        passphrase_transfer: None,
        uses: Some(2),
        shortener: None,
        space: pair.space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_policy::LinkVerb::Post,
        mode: rtk_policy::RetrievalMode::Repeatable,
        messages: vec![],
        expiry: now.saturating_add(DurationMs::from_hours(2)),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: Some(Box::new(serde_json::from_value(metadata).unwrap())),
    };
    let arguments = serde_json::to_string(&request).unwrap();
    let (status, created) = daemon
        .cli(&["link", "create", "--args", &arguments], None)
        .await;
    assert!(status.success(), "{created}");
    let url = created["reply"]["result"]["share_url"].as_str().unwrap();
    url.to_owned()
}

/// The deposited secrets that `daemon` keeps its creator's authority over.
fn deposited(daemon: &Daemon) -> Vec<rtk_types::SecretHandleId> {
    let Ok(records) = std::fs::read_dir(daemon.state.path().join("secret-policies")) else {
        return Vec::new();
    };
    records
        .filter_map(|record| {
            let path = record.unwrap().path();
            path.file_stem()?.to_str()?.parse().ok()
        })
        .collect()
}

/// What the custodian of the stopped daemon in `state` recorded of `handle`, by its own ledger.
async fn custodian_ledger(
    state: &std::path::Path,
    handle: rtk_types::SecretHandleId,
) -> Vec<rtk_custodian::LedgerEvent> {
    use rtk_crypto::{FileKeyStore, MachineId, MachineKey, Unlock};
    let directory = state.join("custodian");
    let machine = MachineId::detect().unwrap();
    let key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let keys = FileKeyStore::open(
        &directory.join("keys.rce"),
        Unlock::MachineKey(&key),
        &machine,
    )
    .unwrap();
    let custodian = rtk_custodian::Custodian::open(rtk_custodian::CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: rtk_custodian::StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: std::sync::Arc::new(keys),
        clock: std::sync::Arc::new(rtk_env::SystemClock),
        network: None,
        compute: std::sync::Arc::new(
            rtk_crypto::ComputePool::new(
                std::num::NonZeroUsize::MIN,
                std::num::NonZeroUsize::new(16).unwrap(),
            )
            .unwrap(),
        ),
        conformance: rtk_custodian::ConformanceInput {
            issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
            facts: rtk_secrets::custody::Conformance {
                claimed: rtk_types::CustodianClass::Sc3,
                signed_build_statement: false,
                kt_digest_bound: false,
                every_construction_listed: false,
                reproducible_harness_pass: false,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec!["the stopped daemon's custodian, opened to read its ledger".into()],
        },
        cells: rtk_custodian::CellBackend::Unavailable,
        rng: Box::new(rand_core::OsRng),
        gate_minted_lifetime: rtk_custodian::CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap();
    let entries = custodian.ledger(handle, 0).await.unwrap();
    entries
        .into_iter()
        .map(|entry| entry.statement.event)
        .collect()
}

/// §13.5, §4.3: a member is removed while its custodian imports what somebody deposited for it. It
/// is told of the secret in no space, so its custodian does not keep it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_members_custodian_loses_what_was_deposited_for_it() {
    let mut pair = pair().await;
    pair.bob_joins().await;
    let (bob, _) = pair.people[1];
    let role = serde_json::json!({
        "space": pair.space,
        "role": "boxes",
        "if_generation": 0,
        "rights": ["link:create:L1", "secret:create"],
        "constraints": [],
        "holders": [bob],
        "parents": [],
        "expires": null,
        "reason": "takes deposits for the team",
    })
    .to_string();
    let (status, reply) = pair
        .alice
        .cli(&["role", "create", "--args", &role], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Bob may create secrets", || {
        pair.may(bob, "secret:create", &pair.bob)
    })
    .await;
    // His custodian holds an import for a while before it says so.
    pair.bob
        .restart_with_failpoints("custodian.ingest.after_register=sleep(20000)")
        .await;
    up(&pair.bob, &pair.remote).await;
    let url = secret_box(&pair, &pair.bob, bob).await;

    let secret = b"a credential for Bob".as_slice();
    let post = pair.alice.cli(&["link", "post", &url], Some(secret));
    let removal = async {
        until("Bob's custodian is given the secret", || async {
            !deposited(&pair.bob).is_empty()
        })
        .await;
        let handle = deposited(&pair.bob)[0];
        tokio::time::sleep(Duration::from_secs(5)).await;
        let target = MemberRequest {
            space: pair.space,
            principal: bob,
        };
        completed(pair.alice.call::<ops::SpaceRemove>(&target).await);
        until("Bob's daemon gives the secret up", || async {
            deposited(&pair.bob).is_empty()
        })
        .await;
        handle
    };
    let ((_, answer), handle) = tokio::join!(post, removal);
    assert_ne!(answer["reply"]["status"], "completed", "{answer}");
    drop(pair.bob.process.take());
    let events = custodian_ledger(pair.bob.state.path(), handle).await;
    assert!(
        matches!(events.last(), Some(rtk_custodian::LedgerEvent::Burn)),
        "{events:?}"
    );
}
