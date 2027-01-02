#![cfg(unix)]
//! Member-sensitive service operations exercised through the public Unix-socket API.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/gifts.rs"]
mod gifts;
#[path = "../../rtk-sdk/tests/common/retry.rs"]
mod retry;

use common::{Member, Pki, WAIT, close_broker_client, eventually, introduce, join};
use rtk_api::{Operation, Request, dto::*, ops};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{Audience, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{AuthorityRules, BrokerClient, Compose, Endpoint, SpaceKind};
use rtk_types::{DurationMs, Generation, Outcome, RequestId, SpaceId, ThreadId, WakeLevel};
use rtkd_core::api::{ApiCaller, ApiExecutor, LocalApi};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct Executor(Arc<rtkd_core::ops::DispatchContext>);
impl ApiExecutor for Executor {
    async fn decide_in_shell(
        &self,
        caller: ApiCaller,
        proposal: rtk_types::ProposalId,
        decision: rtkd_core::ceremony::ShellDecision,
    ) -> rtkd_core::Result<serde_json::Value> {
        self.0
            .clone()
            .decide_in_shell(caller, proposal, decision)
            .await
    }
    async fn execute(
        &self,
        _: ApiCaller,
        request: Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        rtkd_core::ops::dispatch(request.operation(), request, self.0.clone()).await
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn report_is_franked_journaled_and_sent_only_to_the_declared_moderator() {
    let team = Team::new().await;
    let id = team
        .bob
        .endpoint
        .send_text(team.space, team.thread, "franked source text".into())
        .await
        .unwrap();
    let seq = team.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor
            >= seq
    })
    .await;
    let source = team.bob.endpoint.sent_ref(id).await.unwrap();
    let (a, b) = team.sockets().await;
    let request = ReportRequest {
        messages: vec![source],
        context: vec![],
        moderator: team.bob.principal,
        reason: "review this message".into(),
    };
    refused(a.call::<ops::Report>(&request).await, Outcome::PolicyDenied);
    let mut rights = team
        .alice
        .endpoint
        .authority_view(team.space, team.alice.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(Right::new("report").unwrap());
    rights.insert(Right::new("secret:create").unwrap());
    let id = team
        .alice
        .endpoint
        .publish_authority(
            team.space,
            team.alice.principal,
            AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let recipient = team
        .bob
        .endpoint
        .accept_reports(
            false,
            DurationMs::from_days(1),
            team.pki.now().saturating_add(DurationMs::from_days(2)),
            "no onward disclosure".into(),
        )
        .await
        .unwrap();
    let id = team
        .alice
        .endpoint
        .declare_reporting(rtk_sdk::ReportingPolicy {
            space: team.space,
            recipient: Some(recipient),
        })
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    refused(
        a.call::<ops::Report>(&ReportRequest {
            moderator: team.alice.principal,
            ..request.clone()
        })
        .await,
        Outcome::PolicyDenied,
    );
    let sent = completed(a.call::<ops::Report>(&request).await);
    eventually(&team.bob.endpoint, || async {
        team.bob
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor
            >= sent.message.seq
    })
    .await;
    let body = team.bob.endpoint.body(sent.message).await.unwrap();
    let Payload::Report(bytes) = body.payload else {
        panic!("report payload");
    };
    assert!(
        !bytes
            .windows(b"franked source text".len())
            .any(|window| window == b"franked source text")
    );
    // Every member's group key opens this message, so the reason is sealed to Bob as well.
    let reason = request.reason.as_bytes();
    assert!(!bytes.windows(reason.len()).any(|window| window == reason));
    let rtk_sdk::ReportBundle {
        reported: packets,
        context,
        ..
    } = rtk_codec::from_slice(&bytes).unwrap();
    assert!(context.is_empty());
    // A passive read must not claim a MAC check, or tell the broker what was reported.
    let pending = team.bob.endpoint.message_view(sent.message).await.unwrap();
    assert!(
        matches!(pending.content, Some(MessageContent::Report { reported })
        if reported == [ReportedMessage::Unverified { source, outcome: Outcome::PolicyInputStale }])
    );
    let checked = completed(
        b.call::<ops::ReportRead>(&MessageRequest {
            message: sent.message,
        })
        .await,
    );
    assert!(checked.messages[0].verified);
    assert_eq!(
        checked.messages[0].evidence,
        Some(ReportEvidence::TagChecked)
    );
    let read = team.bob.endpoint.read_report(sent.message).await.unwrap();
    assert_eq!(read.reason, request.reason);
    let shown = read.items[0].verified.as_ref().unwrap().body.as_ref();
    assert!(
        matches!(&shown.unwrap().payload, Payload::Text(text) if text.text == "franked source text"),
        "the moderator reads what was reported"
    );
    assert_eq!(packets.len(), 1);
    use rtk_types::HasOutcome;
    let mut wrong_device = packets[0].clone();
    wrong_device.recipient = team.alice.device;
    let mut unjournaled = packets[0].clone();
    unjournaled.expires = unjournaled
        .expires
        .saturating_add(DurationMs::from_millis(1));
    for (ordinal, packet) in [wrong_device, unjournaled, packets[0].clone()]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            team.alice
                .endpoint
                .send_report_packets(
                    team.space,
                    team.bob.principal,
                    rtk_sdk::ReportDraft {
                        reason: "rejected packet".into(),
                        reported: vec![packet],
                        context: vec![],
                    },
                    RequestId::from_bytes([ordinal as u8 + 19; 16]),
                    [ordinal as u8 + 19; 32]
                )
                .await
                .unwrap_err()
                .outcome(),
            if ordinal == 0 {
                Outcome::PolicyDenied
            } else {
                Outcome::JournalUnavailable
            }
        );
    }
    let report = team
        .bob
        .endpoint
        .open_report(packets[0].clone())
        .await
        .unwrap();
    // Even a correctly signed annotation is insufficient when its MAC is wrong.
    let mut annotation = report.annotation().statement.clone();
    annotation.franking_tag.0[0] ^= 1;
    let query = rtk_broker::report_tag::Query {
        header: report.header().clone(),
        annotation: rtk_proto::Signed::sign(annotation, &team.pki.broker).unwrap(),
    };
    let response = team
        .b
        .domain_request(
            rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            rtk_broker::report_tag::CHECK.into(),
            query,
        )
        .await
        .unwrap();
    let rejected: rtk_proto::Signed<rtk_broker::report_tag::Check> =
        rtk_codec::from_slice(&response.body).unwrap();
    assert!(
        !rejected
            .verify(&team.pki.broker.verifying_key())
            .unwrap()
            .valid
    );
    let roster = [(
        team.bob.device,
        rtk_retention::integrity::DeviceAuthority {
            principal: team.bob.principal,
            key: team.bob.endpoint.device_key(),
        },
    )]
    .into();
    let verified = rtk_retention::report::verify_report(
        &report,
        &roster,
        &team.pki.broker.verifying_key(),
        &rtk_crypto::BrokerFrankingKey::generate(&mut rtk_crypto::SeededRng::from_u64(77)),
    )
    .unwrap();
    assert_eq!(verified.message, source);
    // The moderator reads the reported content itself, checked. The reporter, who holds no
    // moderator key, is told that its packet proves nothing here.
    let shown = team.bob.endpoint.message_view(sent.message).await.unwrap();
    assert_eq!(shown.text.as_deref(), Some(request.reason.as_str()));
    let Some(MessageContent::Report { reported }) = shown.content else {
        panic!("report content");
    };
    assert!(matches!(
        reported.as_slice(),
        [ReportedMessage::Verified { evidence: ReportEvidence::TagChecked, source: reported, sender, text: Some(text), .. }]
            if *reported == source && *sender == team.bob.device && text == "franked source text"
    ));
    let sent_view = team
        .alice
        .endpoint
        .message_view(sent.message)
        .await
        .unwrap();
    assert!(matches!(
        sent_view.content,
        Some(MessageContent::Report { reported }) if reported
            == [ReportedMessage::Unverified { source, outcome: Outcome::NotVisible }]
    ));
    assert_eq!(
        team.alice
            .endpoint
            .disclosures(team.space, None, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let disclosures = team
        .alice
        .endpoint
        .disclosures(team.space, None, 10)
        .await
        .unwrap();
    let intent = &disclosures[0].intent.statement;
    let disclosure = completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Disclosure(intent.ledger_id.into()),
            diagram: true,
        })
        .await,
    );
    let detail = &disclosure.detail.as_ref().unwrap()["disclosure"];
    assert_eq!(detail["intent"]["space"], serde_json::json!(team.space));
    assert_eq!(
        detail["intent"]["attempt_id"],
        serde_json::json!(intent.attempt_id)
    );
    assert_eq!(detail["state"], "acknowledged");
    assert!(disclosure.mermaid.is_some());
    assert!(
        !serde_json::to_string(&disclosure)
            .unwrap()
            .contains("franked source text")
    );
    let id = team
        .bob
        .endpoint
        .send_text(team.space, team.thread, "preserve this".into())
        .await
        .unwrap();
    let seq = team.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor
            >= seq
    })
    .await;
    let kept = team.bob.endpoint.sent_ref(id).await.unwrap();
    assert_eq!(kept.seq, seq);
    completed(
        a.call::<ops::ReportPreserve>(&MessageRequest { message: kept })
            .await,
    );
    team.alice.endpoint.burn_local(kept).await.unwrap();
    for reason in ["first report", "another report"] {
        let late = ReportRequest {
            messages: vec![kept],
            reason: reason.into(),
            ..request.clone()
        };
        let sent = completed(a.call::<ops::Report>(&late).await);
        let retry = completed(a.call::<ops::Report>(&late).await);
        assert_eq!(sent.message, retry.message);
        team.settle().await;
        let read = team.b.read_report(sent.message).await.unwrap();
        assert_eq!(read.reason, reason);
        assert_eq!(read.items[0].verified.as_ref().unwrap().entry.message, kept);
    }
    let entries = team
        .alice
        .endpoint
        .disclosures(team.space, None, 20)
        .await
        .unwrap();
    let mut paths: Vec<_> = entries
        .iter()
        .map(|row| &row.intent.statement)
        .filter(|intent| intent.object == rtk_proto::DisclosedObject::Message(kept))
        .map(|intent| {
            serde_json::to_value(&intent.path)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    paths.sort();
    assert_eq!(paths, ["report", "report", "report-preserve"]);
    team.alice.endpoint.burn_local(source).await.unwrap();
    refused(
        a.call::<ops::Report>(&request).await,
        Outcome::BurnedBeforeDelivery,
    );
    let (mut payload, _) = gifts::sealed(&team.alice, team.space, 64, 1, &[&team.alice]).await;
    payload.policy = policy_for_report(&team, &payload);
    let id = team
        .alice
        .endpoint
        .send(Compose::new(
            team.space,
            team.thread,
            Payload::Secret(payload),
        ))
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let gift = team.alice.endpoint.sent_ref(id).await.unwrap();
    let sent = completed(
        a.call::<ops::Report>(&ReportRequest {
            messages: vec![gift],
            ..request
        })
        .await,
    );
    team.settle().await;
    let read = completed(
        b.call::<ops::ReportRead>(&MessageRequest {
            message: sent.message,
        })
        .await,
    );
    let detail = serde_json::to_value(read).unwrap();
    let ordinary =
        serde_json::to_value(team.bob.endpoint.message_view(sent.message).await.unwrap()).unwrap();
    for item in [&detail["messages"][0], &ordinary["content"]["reported"][0]] {
        assert_eq!(
            item["use_policy"]["uses"][0]["name"], "http-header",
            "{item}"
        );
        assert!(item["use_policy"].get("token").is_none());
        assert!(!item.to_string().contains("envelopes"));
    }
    let original = team.alice.endpoint.message_view(gift).await.unwrap();
    assert!(
        !serde_json::to_string(&original)
            .unwrap()
            .contains("http-header")
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

struct Socket {
    client: rtk_api::LocalClient,
    authorization: rtk_ipc::BearerToken,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<rtkd_core::Result<()>>,
    _directory: tempfile::TempDir,
}

impl Socket {
    async fn start(endpoint: Endpoint, broker: Arc<BrokerClient>, pki: &Pki) -> Self {
        Self::open(endpoint, Some(broker), pki).await
    }

    async fn open(endpoint: Endpoint, broker: Option<Arc<BrokerClient>>, pki: &Pki) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("api.sock");
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let (changes, _) = watch::channel(0);
        let runtime = Arc::new(
            rtkd_core::endpoint::EndpointRuntime::from_endpoint(
                endpoint,
                pki.release.clone(),
                pki.root.verifying_key(),
                directory.path().to_owned(),
                broker,
            )
            .await
            .unwrap(),
        );
        let executor = Arc::new(Executor(Arc::new(rtkd_core::ops::DispatchContext {
            endpoint: Some(runtime),
            config: rtkd_core::config::ConfigStore::open(
                directory.path().join("daemon.toml"),
                Default::default(),
                pki.pool.clone(),
            )
            .unwrap(),
            classes: ClassReport {
                construction_id: None,
                enforcement: rtk_types::EnforcementClass::X0,
                custodian: rtk_types::CustodianClass::Sc3,
                controller: rtk_types::ControllerSeparation::Cc3,
                delegate: rtk_types::DelegateClass::D2,
                basis: ClassBasis::Declared,
                s2_guidance: None,
                x2_unavailable: None,
                unavailable: vec![],
            },
            running: vec![DaemonRole::Endpoint],
            peers: vec![],
            custodian: None,
            state_dir: directory.path().to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: rtkd_core::api::AgentDirectory::new(token.id()),
            caller: None,
            lifecycle: Default::default(),
        })));
        let api = LocalApi::bind(
            &path,
            nix::unistd::geteuid().as_raw(),
            tokens,
            executor,
            &rtkd_core::config::LoopbackConfig::default(),
        )
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let task = tokio::spawn(async move { api.run(stop.cancelled()).await });
        let mut client = rtk_api::LocalClient::new(path, nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        Self {
            client,
            authorization: token.authorization_header(),
            cancel,
            task,
            _directory: directory,
        }
    }

    async fn call<O: Operation>(&self, input: &O::Request) -> Response<O::Result> {
        self.client
            .call::<O>(input, Duration::from_secs(60))
            .await
            .unwrap()
    }

    // A routine read must still return machine-readable output when it warns its caller.
    async fn warnings(&self) -> String {
        let rtk = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-cli", "rtk"))
            .await
            .unwrap();
        let output = tokio::process::Command::new(rtk)
            .current_dir(self._directory.path())
            .env("RTK_API_SOCKET", self._directory.path().join("api.sock"))
            .env("RTK_API_TOKEN", self.authorization.as_str())
            .args(["--json", "space", "list"])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["reply"]["status"], "completed");
        String::from_utf8(output.stderr).unwrap()
    }

    async fn close(self) {
        self.cancel.cancel();
        self.task.await.unwrap().unwrap();
    }
}

/// §19, §20. A restored server can have either journal restriction, then recover.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_warns_of_the_latest_signed_restore_restriction() {
    use rtk_broker::{JournalReport, JournalSeen, ServingMode};
    use rtk_env::{Clock, ManualClock, SystemClock};
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let member = Member::enroll(&pki, 6571, PrincipalKind::Human).await;
    let socket = Socket::open(member.endpoint.clone(), None, &pki).await;
    let seen = JournalSeen {
        store: rtk_store::Qualification::LocalOnly,
        reachable: true,
    };
    for (mode, expected) in [
        (ServingMode::FailClosed, Some("takes no message")),
        (ServingMode::EvidenceGap, Some("Messages still pass")),
        (ServingMode::Serving, None),
    ] {
        clock.advance(DurationMs::from_secs(1));
        let report = JournalReport {
            authority: seen,
            evidence: seen,
            mode,
            dedup_retention: None,
            at: pki.now(),
        };
        member
            .endpoint
            .record_journal_report(rtk_proto::Signed::sign(report, &pki.broker).unwrap())
            .await
            .unwrap();
        let told = socket.warnings().await;
        for text in ["takes no message", "Messages still pass"] {
            assert_eq!(told.contains(text), expected == Some(text), "{told}");
        }
        assert_eq!(
            told.contains("restored from a backup"),
            expected.is_some(),
            "{told}"
        );
    }
    socket.close().await;
}

/// §4.6. The broker signs a smaller count than it previously confirmed to this device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_warns_when_the_servers_device_checkpoint_goes_back() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 6572, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    endpoint
        .send_text(space, thread, "advance the device counter".into())
        .await
        .unwrap();
    let socket = Socket::open(endpoint.clone(), None, &pki).await;
    let generation = endpoint.device_state().await.unwrap().statement.generation;
    assert!(generation > 0);
    for count in [generation, generation - 1, generation] {
        let challenge = endpoint.startup_challenge().await.unwrap();
        let evidence = rtk_sdk::StartupEvidence {
            device: member.device,
            nonce: challenge.nonce,
            generation: count,
            at: pki.now(),
            epochs: challenge
                .local
                .statement
                .epochs
                .into_iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space,
                    epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        };
        endpoint
            .synchronize_startup(
                rtk_proto::Signed::sign(evidence, &pki.broker).unwrap(),
                vec![],
            )
            .await
            .unwrap();
        let told = socket.warnings().await;
        assert_eq!(
            told.contains("record of this device is older"),
            count < generation,
            "{told}"
        );
        assert_eq!(
            told.contains("rtk space recovery"),
            count < generation,
            "{told}"
        );
    }
    socket.close().await;
}

/// §7.6, §20. The same log has signed two different roots at the admission size.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_log_fork_calls_for_comparing_roots_outside_the_server() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 6573, PrincipalKind::Human).await;
    let proof = &member.facts.kt[0];
    let mut other = proof.lookup.entry.clone();
    other
        .attributes
        .push(rtk_kt::KtAttribute::TouchDevice(member.device));
    let conflicting = common::kt::Log::new().record_entry(other, pki.now());
    assert_eq!(
        proof.checkpoint.head().size,
        conflicting.checkpoint.head().size
    );
    assert_ne!(
        proof.checkpoint.head().root,
        conflicting.checkpoint.head().root
    );
    let watched = member
        .endpoint
        .monitor_transparency(conflicting.checkpoint, vec![], conflicting.lookup, vec![])
        .await
        .unwrap();
    assert_eq!(watched.state, rtk_sdk::MonitorState::Contradicted);
    let socket = Socket::open(member.endpoint.clone(), None, &pki).await;
    let status = completed(socket.call::<ops::DaemonStatus>(&Empty {}).await);
    let id = watched.forks[0].id().unwrap();
    let alert = status
        .identity_alerts
        .iter()
        .find(|item| item.alert == id)
        .unwrap();
    assert_eq!(alert.principal, member.principal);
    assert!(alert.remedy.contains("outside this server"));
    assert!(alert.remedy.contains("compare the roots"));
    assert!(alert.remedy.contains("nobody new is admitted"));
    assert!(!alert.remedy.contains("accept-alerts"));
    assert!(socket.warnings().await.contains(&alert.remedy));
    socket.close().await;
}

struct Team {
    pki: Pki,
    _broker: ServiceBroker,
    alice: Member,
    bob: Member,
    a: Arc<BrokerClient>,
    b: Arc<BrokerClient>,
    space: SpaceId,
    thread: ThreadId,
}

enum ServiceBroker {
    Memory {
        _broker: common::SqliteBroker,
    },
    Native {
        broker:
            Box<rtk_broker::Broker<rtk_store::SqlitePrimaryStore, rtk_store::SqliteJournalStore>>,
        _directory: tempfile::TempDir,
    },
}

fn broker_signer(seed: &[u8; 32]) -> rtk_crypto::SigningKey {
    let mut signing_seed = zeroize::Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        seed,
        b"ratatoskr.broker.signing",
        &mut *signing_seed,
    )
    .unwrap();
    rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed(*signing_seed),
        rtk_crypto::KeyClass::Broker,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retired_signature_cannot_move_a_delivery_to_another_time() {
    use rtk_broker::cut::{Cut, CutItem, Vouched};
    let mut pki = common::system_pki();
    let seed = zeroize::Zeroizing::new([63; 32]);
    pki.broker = broker_signer(&seed);
    let dir = tempfile::tempdir().unwrap();
    let mut file = rtk_crypto::private_fs::create(dir.path().join("broker.seed")).unwrap();
    std::io::Write::write_all(&mut file, seed.as_slice()).unwrap();
    drop(file);
    let keys = rtk_broker::BrokerKeys::load(dir.path(), rtk_broker::KT_KEY_NAME).unwrap();
    assert_eq!(keys.verifying_key(), pki.broker.verifying_key());
    let team = Team::with_pki(pki).await;
    team.settle().await;
    team.b.stop().await.unwrap();
    let receiver = &team.bob.endpoint;
    let cursor = receiver.space_info(team.space).await.unwrap().cursor;
    let sent = team
        .alice
        .endpoint
        .send(Compose::new(
            team.space,
            team.thread,
            Payload::Text(TextPayload {
                text: "before the change".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    let seq = team.a.wait_accepted(sent, WAIT).await.unwrap();
    let ServiceBroker::Memory { _broker: broker } = &team._broker else {
        unreachable!()
    };
    let mut delivery = broker
        .log(team.space)
        .await
        .into_iter()
        .find(|d| d.annotation.statement.seq == seq)
        .unwrap();
    let original = CutItem::of(&delivery.annotation.statement);
    let cut = Cut::new(keys.verifying_key(), vec![Vouched::Item(original)]);
    let change = keys
        .rotate(dir.path(), None, None, &cut, team.pki.now())
        .unwrap();
    receiver
        .take_server_changes(keys.verifying_key(), rtk_broker::KeyLine::new(vec![change]))
        .await
        .unwrap();
    let mut altered = delivery.annotation.statement;
    altered.delivered_at = altered
        .delivered_at
        .saturating_add(DurationMs::from_millis(1));
    delivery.annotation = rtk_proto::Signed::sign(altered, &team.pki.broker).unwrap();
    assert!(
        matches!(receiver.process_delivery(delivery).await, Err(rtk_sdk::SdkError::RetiredSigner { space, seq: position }) if space == team.space && position == seq)
    );
    assert_eq!(
        receiver.space_info(team.space).await.unwrap().cursor,
        cursor
    );
    close_broker_client(team.a).await;
}

impl Team {
    fn memory_connector(
        &self,
    ) -> common::broker::MemoryConnector<rtk_store::SqlitePrimaryStore, rtk_store::SqliteJournalStore>
    {
        let ServiceBroker::Memory { _broker } = &self._broker else {
            panic!("memory fixture required")
        };
        _broker.connector()
    }
    async fn new() -> Self {
        Self::with_pki(common::system_pki()).await
    }
    async fn with_pki(pki: Pki) -> Self {
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, 6501, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, 6502, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = Arc::new(BrokerClient::start(
            alice.endpoint.clone(),
            broker.connector(),
        ));
        let b = Arc::new(BrokerClient::start(
            bob.endpoint.clone(),
            broker.connector(),
        ));
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&pki, &alice, &a, &bob, space).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        Self {
            pki,
            _broker: ServiceBroker::Memory { _broker: broker },
            alice,
            bob,
            a,
            b,
            space,
            thread,
        }
    }

    async fn native() -> Self {
        Self::native_with_network(None).await
    }

    async fn native_with_network(network: Option<rtk_net::Network>) -> Self {
        Self::native_pki(network, common::system_pki()).await
    }

    async fn native_pki(network: Option<rtk_net::Network>, mut pki: Pki) -> Self {
        let seed = [188; 32];
        let keys = rtk_broker::BrokerKeys::from_seed(&seed, "diagnostics-test").unwrap();
        pki.broker = broker_signer(&seed);
        let directory = tempfile::tempdir().unwrap();
        let ca = rtk_testkit::TestCa::new();
        let leases = rtk_broker::Leases::single(keys.broker_id());
        let statement = rtk_broker::operator_statement(&rtk_broker::config::OperatorConfig {
            independence: Default::default(),
            gateway_configs: Vec::new(),
            operator: "diagnostics test".into(),
            jurisdiction: "test".into(),
            client_ip_retention: "test lifetime".into(),
            session_log_retention: "test lifetime".into(),
            audit_log_retention: "test lifetime".into(),
            delivery_record_retention: "test lifetime".into(),
            link_webhook_log_retention: "test lifetime".into(),
            join_request_retention: "test lifetime".into(),
            call_metadata_retention: "test lifetime".into(),
            encryption_layer: None,
            at_rest_encryption: "test fixture".into(),
            backup_retention_days: None,
            legal_demand_policy: "test fixture".into(),
            transparency_report_cadence: "test fixture".into(),
            roles: vec![],
            inclusion: None,
            moderators: Vec::new(),
        });
        let broker = rtk_broker::BrokerBuilder::new(
            rtk_store::SqlitePrimaryStore::open(directory.path().join("primary.db")).unwrap(),
            rtk_store::SqliteJournalStore::open(directory.path().join("authority.db")).unwrap(),
            rtk_store::SqliteJournalStore::open(directory.path().join("evidence.db")).unwrap(),
            keys,
            leases,
            pki.clock.clone(),
            Arc::new(ca.issue_localhost().server_config()),
            "127.0.0.1:0".parse().unwrap(),
            statement,
            Arc::new(rtk_broker::ProviderPush::new(None, None)),
            directory.path().join("state"),
        );
        let broker = match network {
            Some(network) => broker.member_network(network),
            None => broker,
        };
        let broker = broker
            .trust(vec![rtk_broker::TrustAnchor {
                org: pki.org,
                root: pki.root.verifying_key(),
                authorities: vec![pki.authority_cert.clone()],
                namespace: None,
                probationary: false,
                generation: 0,
                signers: None,
            }])
            .start()
            .await
            .unwrap();
        let alice = Member::enroll(&pki, 6501, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, 6502, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        for member in [&alice, &bob] {
            let identity = member.endpoint.identity().await.unwrap();
            broker
                .kt_append(
                    rtk_kt::LookupIdentifier::Principal(member.principal),
                    rtk_kt::KtEntry {
                        principal: member.principal,
                        devices: vec![identity.certificate.statement],
                        custodian_keys: vec![],
                        credentials: vec![identity.credential.statement.clone()],
                        controller_set: identity.credential.statement.controller_set,
                        attributes: vec![],
                    },
                    pki.now(),
                )
                .await
                .unwrap();
        }
        let port = broker.local_addr().port();
        let connector = || {
            rtk_sdk::WssConnector::new(
                common::loopback_network(&ca, pki.clock.clone(), &[port]),
                rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
                rtk_net::Limits::default(),
            )
        };
        let a = Arc::new(BrokerClient::start_bootstrap(
            alice.endpoint.clone(),
            connector(),
        ));
        let b = Arc::new(BrokerClient::start_bootstrap(
            bob.endpoint.clone(),
            connector(),
        ));
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        b.flush();
        join_native(&alice, &a, &bob, space).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        Self {
            pki,
            _broker: ServiceBroker::Native {
                broker: Box::new(broker),
                _directory: directory,
            },
            alice,
            bob,
            a,
            b,
            space,
            thread,
        }
    }

    async fn sockets(&self) -> (Socket, Socket) {
        (
            Socket::start(self.alice.endpoint.clone(), self.a.clone(), &self.pki).await,
            Socket::start(self.bob.endpoint.clone(), self.b.clone(), &self.pki).await,
        )
    }

    async fn settle(&self) {
        let seq = self
            .alice
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .cursor;
        eventually(&self.bob.endpoint, || async {
            self.bob
                .endpoint
                .space_info(self.space)
                .await
                .unwrap()
                .cursor
                >= seq
        })
        .await;
    }
}

/// The real broker's 8,193-report boundary is exercised in delivery.rs.
/// Here replay the first page after restoring a counter to zero. Its
/// eviction of report one is new even though two was previously stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_keeps_a_report_gap_below_the_pre_restore_cursor() {
    let team = Team::new().await;
    let ep = &team.alice.endpoint;
    let id = ep
        .send_text(team.space, team.thread, "receipt history".into())
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let message = ep.sent_ref(id).await.unwrap();
    let ServiceBroker::Memory { _broker: broker } = &team._broker else {
        unreachable!()
    };
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
    for outcome in [Outcome::Overloaded, Outcome::PolicyDenied] {
        broker.keep_denial(rtk_proto::Denial {
            message,
            outcome,
            sealed_rule: None,
        });
    }
    let client = BrokerClient::start(ep.clone(), broker.connector());
    eventually(ep, || async { broker.kept_reads(team.space).contains(&2) }).await;
    assert_eq!(
        ep.message_trace(message)
            .await
            .unwrap()
            .reports_missing_through,
        None
    );
    client.close().await;
    broker.lose_reports(team.space, 1);
    let client = Arc::new(BrokerClient::start(ep.clone(), broker.connector()));
    eventually(ep, || async { broker.kept_reads(team.space).contains(&3) }).await;
    let socket = Socket::start(ep.clone(), client.clone(), &team.pki).await;
    let report = completed(
        socket
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Message(message),
                diagram: false,
            })
            .await,
    );
    assert!(
        report
            .unknown
            .iter()
            .any(|field| field.contains("delivery reports") && field.ends_with("report 1"))
    );
    socket.close().await;
    close_broker_client(client).await;
}

/// Publish `alice`'s new space at a real broker, and admit `bob` into it.
async fn join_native(alice: &Member, a: &BrokerClient, bob: &Member, space: SpaceId) {
    alice.endpoint.publish_space(a, space).await.unwrap();
    a.flush();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(bob, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("fixture consent"),
    };
    let pending = alice.endpoint.admit(offer).await.unwrap();
    alice.endpoint.bind_native_admission(pending).await.unwrap();
    alice
        .endpoint
        .commit_native_change(a, pending.commit)
        .await
        .unwrap();
    bob.endpoint
        .accept_welcome(alice.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.create_space_locator(space).await.is_ok()
    })
    .await;
}

#[track_caller]
fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        reply => panic!("expected completed: {reply:?}"),
    }
}

fn refused<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    assert!(
        matches!(&response.reply, Reply::Reported { outcome, result: None, proposal_id: None, .. } if outcome == &expected),
        "expected {expected}, got {:?}",
        response.reply
    );
}

fn page(space: SpaceId) -> PageRequest {
    PageRequest {
        space: Some(space),
        cursor: None,
        limit: 16,
    }
}

fn send(space: SpaceId, text: &str) -> MessageSendRequest {
    MessageSendRequest {
        space,
        thread: None,
        text: text.into(),
        idempotency_key: RequestId::from_bytes([71; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: Vec::new(),
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    }
}

/// PRD §6.6, §10.1, §14.3, §14.8. A wait, a retry, a price binding and a derived message act on the
/// message, key, ledger and sources that the caller of the local API names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waits_retries_bindings_and_derived_text_act_on_what_they_name() {
    use rtk_delivery::{
        BudgetCommand as Budget, BudgetId, BudgetMode, CostInput, CredentialControl, PriceTable,
    };
    let team = Team::new().await;
    let mut said = Vec::new();
    for text in ["the first finding", "the second finding"] {
        let id = team
            .alice
            .endpoint
            .send_text(team.space, team.thread, text.into())
            .await
            .unwrap();
        team.a.wait_accepted(id, WAIT).await.unwrap();
        said.push(team.alice.endpoint.sent_ref(id).await.unwrap());
    }
    team.settle().await;
    let (a, b) = team.sockets().await;

    let wait = |message, dependency| WaitForRequest {
        message,
        dependencies: vec![dependency],
        deadline: team.pki.now().saturating_add(DurationMs::from_mins(1)),
    };
    assert!(completed(
        b.call::<ops::WaitFor>(&wait(said[1], said[0])).await
    ));
    // The other way round it would wait for something later than itself.
    refused(
        b.call::<ops::WaitFor>(&wait(said[0], said[1])).await,
        Outcome::DependencyMissing,
    );

    let derived = completed(
        b.call::<ops::MessageDerived>(&DerivedTextRequest {
            space: team.space,
            thread: team.thread,
            sources: said.clone(),
            text: "both findings in one line".into(),
        })
        .await,
    );
    let sent = team.bob.endpoint.history(team.space).await.unwrap();
    let sent = sent
        .iter()
        .find(|entry| entry.message.seq == derived.seq)
        .unwrap();
    let lineage = completed(
        b.call::<ops::MessageLineage>(&MessageRequest {
            message: sent.message,
        })
        .await,
    );
    assert_eq!(
        lineage.decode().unwrap().derived_from,
        said.iter().copied().collect()
    );

    let mut request = send(team.space, "sent once");
    request.idempotency_key = RequestId::from_bytes([72; 16]);
    b.call::<ops::MessageSend>(&request).await;
    let mut again = OutboxRedriveRequest {
        space: team.space,
        idempotency_key: request.idempotency_key,
    };
    team.settle().await;
    eventually(&team.bob.endpoint, || async {
        // What the server accepted is never sent a second time.
        matches!(
            b.call::<ops::OutboxRedrive>(&again).await.reply,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        )
    })
    .await;
    again.idempotency_key = RequestId::from_bytes([73; 16]);
    refused(
        b.call::<ops::OutboxRedrive>(&again).await,
        Outcome::NotFound,
    );

    let request = RequestId::from_bytes([74; 16]);
    completed(
        a.call::<ops::RequestSubmit>(&RequestSubmitRequest {
            budget_claim: None,
            role: None,
            independently_reproducible_evidence: false,
            space: team.space,
            thread: team.thread,
            request,
            operation: "send".into(),
            args: serde_json::json!({"text": "report progress"}),
            capability_ref: None,
            parent_request: None,
            deadline: team.pki.now().saturating_add(DurationMs::from_mins(5)),
            wake: WakeLevel::None,
            targets: Vec::new(),
            idempotency_key: RequestId::from_bytes([75; 16]),
        })
        .await,
    );
    let ledger = BudgetId([76; 16]);
    for command in [
        Budget::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 1000,
            concurrency: 1,
        },
        Budget::Prices {
            ledger,
            prices: PriceTable {
                version: Generation(1),
                input_price: 2,
                output_price: 5,
            },
        },
        Budget::Reserve {
            ledger,
            space: team.space,
            request,
            input: CostInput {
                max_input: Some(100),
                max_output: Some(10),
                provider_output_cap: true,
                tool_cost: Some(3),
            },
        },
    ] {
        completed(
            a.call::<ops::BudgetApply>(&BudgetRequest {
                command: Rce::new(&command).unwrap(),
            })
            .await,
        );
    }
    let binding = |ledger, request| BudgetBindingRequest {
        ledger: Rce::new(&ledger).unwrap(),
        request,
    };
    let bound = completed(
        a.call::<ops::BudgetBinding>(&binding(ledger, request))
            .await,
    );
    // 100 tokens at 2, 10 at 5 and 3 for tools.
    let bound = bound.decode().unwrap().reservation.unwrap();
    assert_eq!(bound.maximum.amount(), 253);
    for (ledger, request) in [
        (BudgetId([77; 16]), request),
        (ledger, RequestId::from_bytes([78; 16])),
    ] {
        refused(
            a.call::<ops::BudgetBinding>(&binding(ledger, request))
                .await,
            Outcome::NotFound,
        );
    }
    refused(
        b.call::<ops::RequestRedrive>(&RequestRef {
            space: team.space,
            request: RequestId::from_bytes([78; 16]),
        })
        .await,
        Outcome::NotFound,
    );
    a.close().await;
    b.close().await;
}

/// PRD §17.5: every surface answers one refusal with the same typed outcome. Alice allows no copies
/// of her words, and Bob quotes them through the library, the local API, the CLI and an MCP tool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_surface_reports_the_same_refusal_by_a_recipients_policy() {
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const DECLINED: &str = "declined-by-recipient-policy";

    let (rtk, mcp) = tokio::task::spawn_blocking(|| {
        (
            rtk_testkit::bin_path("rtk-cli", "rtk"),
            rtk_testkit::bin_path("rtk-mcp", "rtk-mcp"),
        )
    })
    .await
    .unwrap();
    let team = Team::new().await;
    let alice = &team.alice.endpoint;
    let decided = alice
        .publish_derivative_consent(team.space, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    team.a.wait_accepted(decided, WAIT).await.unwrap();
    let said = alice
        .send_text(team.space, team.thread, "keep this here".into())
        .await
        .unwrap();
    team.a.wait_accepted(said, WAIT).await.unwrap();
    let said = alice.sent_ref(said).await.unwrap();
    team.settle().await;
    let (a, b) = team.sockets().await;

    let excerpt = rtk_proto::Excerpt::Text("keep this".into());
    let mut quoting = Compose::new(
        team.space,
        team.thread,
        Payload::Text(TextPayload {
            text: "as you said".into(),
            supersedes: None,
        }),
    );
    quoting.reply_to = Some(said);
    quoting.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
        excerpt: excerpt.clone(),
    });
    let library =
        rtk_types::HasOutcome::outcome(&team.bob.endpoint.send(quoting).await.unwrap_err());
    assert_eq!(library, Outcome::DeclinedByRecipientPolicy);
    assert_eq!(json!(library), DECLINED);

    let mut request = send(team.space, "as you said");
    request.reply_to = Some(said);
    request.quote = Some(QuoteInput { excerpt });
    refused(b.call::<ops::MessageSend>(&request).await, library.clone());
    let request = json!(request);

    // Any local program, by the socket alone.
    let path = b._directory.path().join("api.sock");
    let body = request.to_string();
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        ops::MessageSend::spec().path(),
        b.authorization.as_str(),
        body.len(),
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    let (_, answer) = answer.split_once("\r\n\r\n").unwrap();
    let http: Value = serde_json::from_str(answer).unwrap();
    assert_eq!(http["reply"]["outcome"], DECLINED, "{http}");

    let program = |program: &std::path::Path| {
        let mut command = tokio::process::Command::new(program);
        command
            .current_dir(b._directory.path())
            .env("RTK_API_SOCKET", &path)
            .env("RTK_API_TOKEN", b.authorization.as_str())
            .kill_on_drop(true);
        command
    };
    let output = program(&rtk)
        .args(["--json", "send", "--args", &body])
        .output()
        .await
        .unwrap();
    // The exit status that `rtk --help` documents for a refusal by policy.
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let cli: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(cli, http, "the CLI hands on what the daemon answered");

    let mut server = program(&mcp)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = server.stdin.take().unwrap();
    for call in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"message_send","arguments":request}}),
    ] {
        input
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
    }
    drop(input);
    let output = server.wait_with_output().await.unwrap();
    let answers = String::from_utf8(output.stdout).unwrap();
    let tool: Value = serde_json::from_str(answers.lines().last().unwrap()).unwrap();
    assert_eq!(tool["id"], 2, "{answers}");
    let tool = &tool["result"]["structuredContent"];
    assert_eq!(tool, &http, "the tool hands on what the daemon answered");
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notice_replacement_is_active_and_another_author_cannot_replace_it() {
    let team = Team::new().await;
    let (a, b) = team.sockets().await;
    let initial = NoticeRequest {
        space: team.space,
        notice: rtk_proto::NoticePayload {
            safety: false,
            text: "first maintenance".into(),
            scope: "space".into(),
            expiry: team.pki.now().saturating_add(DurationMs::from_hours(1)),
            supersedes: None,
        },
    };
    refused(
        a.call::<ops::NoticePost>(&initial).await,
        Outcome::DurablyQueued,
    );
    let first = tokio::time::timeout(WAIT, async {
        loop {
            let notices = completed(b.call::<ops::NoticeList>(&page(team.space)).await);
            if let Some(notice) = notices
                .items
                .into_iter()
                .find(|notice| notice.text.as_deref() == Some("first maintenance"))
            {
                // Replacing a notice reads the author's local pin, independently of Bob's
                // receive path. Both endpoints must have applied the original first.
                let own = completed(a.call::<ops::NoticeList>(&page(team.space)).await);
                if own.items.iter().any(|own| own.message == notice.message) {
                    break notice.message;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let mut replacement = initial.clone();
    replacement.notice.text = "replacement maintenance".into();
    replacement.notice.supersedes = Some(first);
    // Bob has notice:post but is neither this notice's author nor a space admin. Removing
    // the author/admin guard turns this exact refusal into durably-queued.
    refused(
        b.call::<ops::NoticePost>(&replacement).await,
        Outcome::PolicyDenied,
    );
    refused(
        a.call::<ops::NoticePost>(&replacement).await,
        Outcome::DurablyQueued,
    );
    tokio::time::timeout(WAIT, async {
        loop {
            let notices = completed(b.call::<ops::NoticeList>(&page(team.space)).await);
            if notices.items.len() == 1
                && notices.items[0].text.as_deref() == Some("replacement maintenance")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

/// §6.8, §12.9: a mention reaches its target in a thread it does not follow only once the target
/// has let the mentioner pull it in, which takes a ceremony; stopping that takes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mention_pulls_its_target_in_only_with_a_confirmed_allowance() {
    let team = Team::new().await;
    let (a, b) = team.sockets().await;
    let bob = team.bob.principal;
    let followed = ThreadRequest {
        space: team.space,
        thread: team.thread,
    };
    completed(b.call::<ops::ThreadUnfollow>(&followed).await);
    let id = team
        .bob
        .endpoint
        .send_text(team.space, team.thread, "not following".into())
        .await
        .unwrap();
    let seq = team.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&team.alice.endpoint, || async {
        let info = team.alice.endpoint.space_info(team.space).await.unwrap();
        info.cursor >= seq
    })
    .await;

    // Whether Bob is flagged, and what Alice is told.
    let mention = async |key: u8| {
        let mut request = send(team.space, &format!("ask bob, {key}"));
        request.idempotency_key = RequestId::from_bytes([key; 16]);
        request.mentions = vec![rtk_proto::Mention {
            target: rtk_proto::MentionTarget::Principal(bob),
            start: 4,
            end: 7,
        }];
        assert!(matches!(
            a.call::<ops::MessageSend>(&request).await.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: rtk_types::Outcome::DurablyQueued,
                    ..
                }
        ));
        let search = SearchRequest {
            space: Some(team.space),
            query: request.text.clone(),
            page: page(team.space),
        };
        // Bob may hold the message before Alice has read that it was accepted.
        tokio::time::timeout(WAIT, async {
            loop {
                let mut found = Vec::new();
                for member in [&a, &b] {
                    let page = completed(member.call::<ops::MessageSearch>(&search).await);
                    found.extend(page.items.into_iter().next());
                }
                if let [_, held] = &found[..] {
                    break held.message;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap()
    };
    let flagged = async |message| {
        completed(
            b.call::<ops::Inbox>(&InboxRequest {
                page: page(team.space),
                wait: DurationMs::ZERO,
                mentioned: true,
                replied_to: false,
            })
            .await,
        )
        .messages
        .iter()
        .any(|item| item.message == message)
    };
    let told = async |message, expected: Option<Outcome>| {
        tokio::time::timeout(WAIT, async {
            loop {
                let results = a
                    .call::<ops::MentionResults>(&MessageRequest { message })
                    .await;
                if completed(results)
                    .iter()
                    .any(|report| report.principal == bob && report.outcome == expected)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    };
    let before = mention(81).await;
    assert!(!flagged(before).await);
    told(before, Some(Outcome::ValidNotDelivered)).await;

    let mut pull = MentionPullRequest {
        space: team.space,
        principal: team.alice.principal,
        allow: true,
    };
    let Reply::Reported {
        outcome: Outcome::CeremonyRequired,
        proposal_id: Some(proposal),
        ..
    } = b.call::<ops::MentionPull>(&pull).await.reply
    else {
        panic!("letting a member pull one in is a loosening");
    };
    team.bob
        .endpoint
        .verify_client_release(
            common::release::reviewed(1),
            common::release::update(1, team.pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let rendered = team.bob.endpoint.proposal(proposal).await.unwrap();
    let confirmation = team
        .bob
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    completed(
        b.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: Vec::new(),
            confirmation: Some(Rce::new(&confirmation).unwrap()),
            proposal,
        })
        .await,
    );
    let allowed = mention(82).await;
    assert!(flagged(allowed).await);
    told(allowed, None).await;

    pull.allow = false;
    completed(b.call::<ops::MentionPull>(&pull).await);
    let after = mention(83).await;
    assert!(!flagged(after).await);
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reputation_inputs_keep_signed_responses_and_burned_evidence_remains_an_attestation() {
    let team = Team::new().await;
    let id = team
        .bob
        .endpoint
        .report_defect(
            team.space,
            Some(team.thread),
            rtk_proto::DefectReport {
                target: "build".into(),
                steps: vec!["run it".into()],
                observed: "fails".into(),
                expected: "passes".into(),
                severity: rtk_proto::Severity::High,
                fingerprint: "E0001".into(),
            },
            false,
            rtk_types::RequestId::from_bytes([77; 16]),
            [77; 32],
        )
        .await
        .unwrap();
    team.b.wait_accepted(id, WAIT).await.unwrap();
    let evidence = team.bob.endpoint.sent_ref(id).await.unwrap();
    let (a, b) = team.sockets().await;
    let observed = completed(b.call::<ops::ReputationInspect>(&page(team.space)).await).items;
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].subject, team.alice.principal);
    assert_eq!(observed[0].observer, team.bob.device);
    assert_eq!(observed[0].evidence, evidence);
    assert_eq!(observed[0].observation, ReputationObservation::DefectReport);
    assert_eq!(observed[0].weight_permille, 1000);
    // The subject is shown the same signal, without asking anybody for it.
    tokio::time::timeout(WAIT, async {
        while completed(a.call::<ops::ReputationInspect>(&page(team.space)).await).items != observed
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let response = ReputationResponseRequest {
        evidence,
        response: "Additional context from the subject.".into(),
    };
    refused(
        b.call::<ops::ReputationRespond>(&response).await,
        Outcome::NotFound,
    );
    refused(
        a.call::<ops::ReputationRespond>(&response).await,
        Outcome::DurablyQueued,
    );
    let reference = tokio::time::timeout(WAIT, async {
        loop {
            let inputs = completed(b.call::<ops::ReputationInspect>(&page(team.space)).await);
            if let Some(reference) = inputs.items[0].response {
                break reference;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        completed(
            b.call::<ops::MessageRead>(&MessageRequest { message: reference })
                .await
        )
        .text
        .as_deref(),
        Some(response.response.as_str())
    );
    team.bob.endpoint.burn_local(evidence).await.unwrap();
    let after = completed(b.call::<ops::ReputationInspect>(&page(team.space)).await);
    assert_eq!(after.items.len(), 1);
    assert!(!after.items[0].evidence_available);
    assert_eq!(after.items[0].weight_permille, 500);
    assert_eq!(after.items[0].response, Some(reference));
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

async fn submit_charge(team: &Team) -> (RequestId, rtk_types::MessageRef) {
    let capability = team
        .alice
        .endpoint
        .grant_capability(
            team.space,
            team.alice.endpoint.device_key(),
            [Right::new(common::CHARGE_E2).unwrap()].into(),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = team
        .alice
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space: team.space,
            thread: team.thread,
            op: common::CHARGE_E2.into(),
            args: rtk_codec::to_vec(&1u32).unwrap(),
            capability,
            deadline: team.pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    (request, team.alice.endpoint.sent_ref(id).await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_denial_is_generic_even_in_the_recipients_diagram() {
    let team = Team::new().await;
    let mut next = common::consent::manifest(&team.bob).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.push(common::consent::rule(
        rtk_proto::ConsentSubject::Principal(team.alice.principal),
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentDecision::Deny,
    ));
    team.bob.endpoint.narrow_consent(next).await.unwrap();
    let (_, message) = submit_charge(&team).await;
    eventually(&team.alice.endpoint, || async {
        team.alice.endpoint.denial(message).await.unwrap()
            == Some(Outcome::DeclinedByRecipientPolicy)
    })
    .await;
    let (a, b) = team.sockets().await;
    let query = ExplainRequest {
        target: ExplainTarget::Message(message),
        diagram: true,
    };
    let local = completed(b.call::<ops::Explain>(&query).await);
    let denial = local
        .denials
        .iter()
        .find(|d| d.outcome == Outcome::DeclinedByExecutor)
        .unwrap();
    assert!(denial.published_reason.is_none());
    assert!(denial.meaning.as_ref().unwrap().contains("rtk consent ls"));
    assert!(local.mermaid.as_ref().unwrap().contains("rtk consent ls"));
    assert!(
        !serde_json::to_string(&local)
            .unwrap()
            .contains("Refused by your rule for")
    );
    let remote = completed(a.call::<ops::Explain>(&query).await);
    assert!(
        remote.denials.iter().any(
            |d| d.outcome == Outcome::DeclinedByRecipientPolicy && d.published_reason.is_none()
        )
    );
    assert!(
        !serde_json::to_string(&remote)
            .unwrap()
            .contains("rtk consent ls")
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

async fn claimed_request(team: &Team) -> RequestId {
    let (request, _) = submit_charge(team).await;
    rtk_sdk::EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    let seq = team
        .bob
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .cursor;
    eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor
            >= seq
    })
    .await;
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redrive_returns_the_same_request_to_the_handler_after_quarantine() {
    let team = Team::new().await;
    retry::set_retry_policy(&team.bob, rtk_delivery::RetryPolicy::webhook(4, 1).unwrap());
    let request = claimed_request(&team).await;
    let input = RequestRef {
        space: team.space,
        request,
    };
    let handler = &team.bob.endpoint;
    let first = handler.next_dispatch().await.unwrap().unwrap().message;
    let row = handler
        .report_handling(team.space, request, Generation(1), Some(Outcome::Failed))
        .await
        .unwrap();
    assert_eq!(row.state(), rtk_delivery::DeliveryState::Quarantined);
    for endpoint in [&team.alice.endpoint, handler] {
        eventually(endpoint, || async {
            endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap()
                .state
                == rtk_delivery::RequestState::OperationallyClosed
        })
        .await;
    }
    assert!(handler.next_dispatch().await.unwrap().is_none());
    let b = Socket::start(handler.clone(), team.b.clone(), &team.pki).await;
    let reopened = completed(b.call::<ops::RequestRedrive>(&input).await);
    assert_eq!(reopened.request, request);
    assert!(matches!(reopened.state, RequestStateView::Submitted));
    assert_eq!(
        handler.next_dispatch().await.unwrap().unwrap().message,
        first
    );
    let row = handler
        .report_handling(team.space, request, Generation(1), None)
        .await
        .unwrap();
    assert_eq!(row.state(), rtk_delivery::DeliveryState::Handled);
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progress_renews_only_the_current_claim_holders_request() {
    let team = Team::new().await;
    let request = claimed_request(&team).await;
    let (a, b) = team.sockets().await;
    // The request is known and claimed. It must not be redriven while it is live.
    refused(
        b.call::<ops::RequestRedrive>(&RequestRef {
            space: team.space,
            request,
        })
        .await,
        Outcome::PolicyDenied,
    );
    let progress = ProgressRequest {
        space: team.space,
        progress: rtk_proto::ProgressPayload {
            request,
            note: "running".into(),
        },
    };
    refused(
        a.call::<ops::ProgressSend>(&progress).await,
        Outcome::Fenced,
    );
    refused(
        b.call::<ops::ProgressSend>(&progress).await,
        Outcome::DurablyQueued,
    );
    tokio::time::timeout(WAIT, async {
        loop {
            let mut found = false;
            for entry in team.alice.endpoint.history(team.space).await.unwrap() {
                if entry.kind == rtk_types::Kind::Progress
                    && team.alice.endpoint.body(entry.message).await.is_ok_and(
                        |body| matches!(body.payload, Payload::Progress(p) if p.note == "running"),
                    )
                {
                    found = true;
                    break;
                }
            }
            if found {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachment_ranges_are_authenticated_and_a_local_burn_refuses_reading() {
    let team = Team::new().await;
    let data = b"attachment privacy canary ".repeat(17000);
    let attachment = team
        .alice
        .endpoint
        .prepare_attachment(
            team.space,
            std::io::Cursor::new(data.clone()),
            "data.txt".into(),
            "text/plain".into(),
            data.len() as u64,
            team.b.as_ref(),
        )
        .await
        .unwrap();
    let mut compose = Compose::new(
        team.space,
        team.thread,
        Payload::Text(TextPayload {
            text: "file".into(),
            supersedes: None,
        }),
    );
    compose.attachments.push(attachment);
    let id = team.alice.endpoint.send(compose).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    let message = team.alice.endpoint.sent_ref(id).await.unwrap();
    let (a, b) = team.sockets().await;
    let request = AttachmentReadRequest {
        message,
        index: 0,
        offset: 37,
        length: 113,
    };
    assert_eq!(
        completed(b.call::<ops::AttachmentRead>(&request).await).data,
        data[37..150]
    );
    let tail = AttachmentReadRequest {
        offset: data.len() as u64 - 7,
        length: 7,
        ..request.clone()
    };
    assert!(completed(b.call::<ops::AttachmentRead>(&tail).await).complete);
    refused(
        b.call::<ops::AttachmentRead>(&AttachmentReadRequest {
            index: 1,
            ..request.clone()
        })
        .await,
        Outcome::NotFound,
    );
    let id = team
        .alice
        .endpoint
        .publish_authority(
            team.space,
            team.bob.principal,
            AuthorityRules {
                rights: Some(Default::default()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    refused(
        b.call::<ops::AttachmentRead>(&request).await,
        Outcome::NotVisible,
    );
    let id = team
        .alice
        .endpoint
        .publish_authority(
            team.space,
            team.bob.principal,
            AuthorityRules {
                rights: Some([Right::new("read").unwrap()].into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    team.bob.endpoint.burn_local(message).await.unwrap();
    refused(
        b.call::<ops::AttachmentRead>(&request).await,
        Outcome::TargetBurned,
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preflight_is_read_only_and_unknown_consent_and_read_rights_are_preserved() {
    use rtk_env::Clock;
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()));
    let team = Team::with_pki(Pki::new(clock.clone())).await;
    let id = team
        .alice
        .endpoint
        .send_text(
            team.space,
            team.thread,
            "diagnostic content must remain sealed".into(),
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    let message = team.alice.endpoint.sent_ref(id).await.unwrap();
    let (a, b) = team.sockets().await;
    let before = team.bob.endpoint.history(team.space).await.unwrap().len();
    let ServiceBroker::Memory { _broker: broker } = &team._broker else {
        unreachable!()
    };
    let accepted = broker.accepted();
    let preview = completed(
        b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not submitted")),
            cached_only: true,
        })
        .await,
    );
    let repeated = completed(
        b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not submitted")),
            cached_only: true,
        })
        .await,
    );
    assert_eq!(
        preview.snapshot, repeated.snapshot,
        "identical policy has one snapshot ID"
    );
    clock.advance(DurationMs::from_secs(1));
    let refreshed = completed(
        b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not submitted")),
            cached_only: false,
        })
        .await,
    );
    assert!(
        !refreshed.cached_only,
        "the receiver covered the position observed at the broker"
    );
    assert_ne!(
        preview.snapshot, refreshed.snapshot,
        "expiry decisions use the captured time"
    );
    // The same negotiated session loses E1 when the primary stops waiting for copies.
    let sessions = broker.session_counter();
    let e1 = |answer: &PreflightResult| {
        answer
            .unavailable
            .iter()
            .find(|g| g.capability.as_str() == "store.e1")
            .map(|g| g.outcome.clone())
    };
    assert_eq!(e1(&preview), Some(Outcome::Unknown));
    assert!(
        preview
            .unknown
            .iter()
            .any(|field| field.contains("store.e1"))
    );
    assert_eq!(e1(&refreshed), None);
    broker.replication_lag(true);
    let lagging = completed(
        b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not submitted")),
            cached_only: false,
        })
        .await,
    );
    assert_eq!(e1(&lagging), Some(Outcome::CapabilityAbsent));
    assert!(!lagging.cached_only);
    assert_ne!(lagging.snapshot, refreshed.snapshot);
    broker.replication_lag(false);
    let restored = completed(
        b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not submitted")),
            cached_only: false,
        })
        .await,
    );
    assert_eq!(e1(&restored), None);
    assert_eq!(broker.session_counter(), sessions);
    assert_eq!(broker.accepted(), accepted);
    let device = completed(
        b.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Device(team.alice.device),
            diagram: true,
        })
        .await,
    );
    assert!(device.detail.is_some() && device.mermaid.is_some());
    assert_eq!(
        device.detail.as_ref().unwrap()["device"]["principal"],
        serde_json::json!(team.alice.principal)
    );
    assert_eq!(
        device.detail.as_ref().unwrap()["device"]["id"],
        serde_json::json!(team.alice.device)
    );
    let consent = completed(
        b.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Consent(team.alice.principal),
            diagram: false,
        })
        .await,
    );
    assert!(
        consent.detail.as_ref().unwrap()["consent"]["derivative_enforcement"]
            .as_str()
            .unwrap()
            .contains("advisory at X0")
    );
    assert_eq!(
        consent.detail.as_ref().unwrap()["consent"]["principal"],
        serde_json::json!(team.alice.principal)
    );
    assert_eq!(
        consent.detail.as_ref().unwrap()["consent"]["outcome"],
        "unknown"
    );
    assert!(consent.detail.as_ref().unwrap()["consent"]["published"].is_null());
    let duties = &consent.detail.as_ref().unwrap()["consent"]["non_waivable"];
    let duties = duties.as_str().unwrap();
    for duty in [
        "andon",
        "cancel",
        "revocation",
        "removal",
        "space:admin",
        "audit",
        "envelope",
        "rtk space leave",
    ] {
        assert!(duties.contains(duty), "{duties}");
    }
    assert!(preview.advisory && preview.cached_only);
    assert_ne!(preview.snapshot.0, [0; 32]);
    assert_eq!(preview.recipients.len(), 2);
    assert!(
        preview
            .recipients
            .iter()
            .all(|recipient| recipient.reached == Prediction::Unknown && recipient.wake.is_none())
    );
    assert_eq!(
        team.bob.endpoint.history(team.space).await.unwrap().len(),
        before
    );
    let own = completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Wake(message),
            diagram: false,
        })
        .await,
    );
    let sequenced = own
        .lifecycle
        .iter()
        .find(|step| step.stage == TraceStage::Sequenced)
        .unwrap();
    assert!(
        own.lifecycle
            .iter()
            .any(|step| step.stage == TraceStage::Accepted && step.at == sequenced.at)
    );
    let explanation = completed(
        b.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Wake(message),
            diagram: true,
        })
        .await,
    );
    assert!(
        explanation
            .lifecycle
            .iter()
            .any(|step| step.stage == TraceStage::Validated)
    );
    assert_eq!(explanation.generation, Some(Generation(1)));
    assert_eq!(
        explanation.wake.as_ref().unwrap().requested,
        WakeLevel::None
    );
    assert!(explanation.mermaid.is_some());
    assert!(
        !serde_json::to_string(&explanation)
            .unwrap()
            .contains("diagnostic content must remain sealed")
    );
    let explained_message = completed(
        b.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Message(message),
            diagram: false,
        })
        .await,
    );
    assert_eq!(
        explained_message.detail.as_ref().unwrap()["message"]["message"],
        serde_json::json!(message)
    );
    assert!(
        explained_message
            .lifecycle
            .iter()
            .any(|step| step.stage == TraceStage::Sequenced)
    );
    assert!(
        !serde_json::to_string(&explained_message)
            .unwrap()
            .contains("diagnostic content must remain sealed")
    );
    let id = team
        .alice
        .endpoint
        .publish_authority(
            team.space,
            team.bob.principal,
            AuthorityRules {
                rights: Some([Right::new("read").unwrap()].into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    assert!(matches!(b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not authorized")),
            cached_only: true,
        }).await.reply, Reply::Reported {outcome: Outcome::PolicyDenied, result: Some(report), ..} if report.snapshot.0 != [0; 32] && report.recipients.is_empty()));
    refused(
        b.call::<ops::MessageSend>(&send(team.space, "not authorized"))
            .await,
        Outcome::PolicyDenied,
    );
    let id = team
        .alice
        .endpoint
        .publish_authority(
            team.space,
            team.bob.principal,
            AuthorityRules {
                rights: Some(Default::default()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    for reference in [
        message,
        rtk_types::MessageRef {
            space: rtk_types::SpaceId::from_bytes([239; 16]),
            ..message
        },
    ] {
        for target in [
            ExplainTarget::Message(reference),
            ExplainTarget::Wake(reference),
        ] {
            refused(
                b.call::<ops::Explain>(&ExplainRequest {
                    target,
                    diagram: true,
                })
                .await,
                Outcome::NotFound,
            );
        }
    }
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sender_can_explain_a_delayed_wake_before_dispatch() {
    let team = Team::new().await;
    let mut compose = Compose::new(
        team.space,
        team.thread,
        Payload::Text(TextPayload {
            text: "waiting for activation".into(),
            supersedes: None,
        }),
    );
    compose.wake = WakeLevel::Normal;
    compose.wake_targets = [team.bob.principal].into();
    let id = team.alice.endpoint.send(compose).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    let message = team.alice.endpoint.sent_ref(id).await.unwrap();
    team.bob
        .endpoint
        .report_activation_overload()
        .await
        .unwrap();
    eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .activation_overload(message)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let (a, b) = team.sockets().await;
    let explanation = completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Wake(message),
            diagram: false,
        })
        .await,
    );
    assert!(
        explanation
            .denials
            .iter()
            .any(|trace| trace.outcome == Outcome::Overloaded
                && trace.retry_after == Some(DurationMs::from_secs(1)))
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_post_needs_a_scoped_export_grant_and_a_bound_human_approval() {
    approved_copy(false).await;
}

/// PRD §3.4 path 4, §3.5, §6.6: an ordinary member that sends what it reads to a service of the host
/// makes the host a reader of its space. A space that lets its host read nothing gives no copy
/// there, whatever grant the sender holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cross_post_is_refused_where_a_member_declares_a_service_of_the_host() {
    use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
    let team = Team::new().await;
    let alice = &team.alice.endpoint;
    let destination = alice
        .create_space(
            team.pki.template(SpaceTemplate::Community),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    join(&team.pki, &team.alice, &team.a, &team.bob, destination).await;
    let place = alice.space_info(destination).await.unwrap();
    let id = alice
        .publish_derivative_consent(team.space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let mut compose = Compose::new(
        team.space,
        team.thread,
        Payload::Text(TextPayload {
            text: "not for the host".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
    let id = alice.send(compose).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let source = alice.sent_ref(id).await.unwrap();
    let grant = AuthorityRules {
        export_grants: vec![rtk_sdk::ExportGrant {
            right: Right::new("declassify").unwrap(),
            source_thread: Some(team.thread),
            destination,
            audience: place.members.clone(),
            issued_at: team.pki.now(),
            expiry: team.pki.now().saturating_add(DurationMs::from_mins(30)),
        }],
        ..Default::default()
    };
    let id = alice
        .publish_authority(team.space, team.alice.principal, grant)
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let (a, b) = team.sockets().await;
    let copy = |key| MessageCopyRequest {
        separate_export: false,
        sources: vec![source],
        destination,
        thread: Some(place.main_thread),
        idempotency_key: RequestId::from_bytes([key; 16]),
    };
    // Nobody there sends anything to the host yet: only the human approval is missing.
    let reply = a.call::<ops::MessageCrossPost>(&copy(111)).await.reply;
    assert!(
        matches!(
            reply,
            Reply::Reported {
                outcome: Outcome::CeremonyRequired,
                ..
            }
        ),
        "{reply:?}"
    );

    let allowed = AuthorityRules {
        host_exports: true,
        ..Default::default()
    };
    let id = alice
        .publish_authority(destination, team.bob.principal, allowed)
        .await
        .unwrap();
    let seq = team.a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&team.bob.endpoint, || async {
        let info = team.bob.endpoint.space_info(destination).await.unwrap();
        info.cursor >= seq
    })
    .await;
    let host: rtk_types::OperatingParty = "Example Host".parse().unwrap();
    let mut model = Destination {
        id: DestinationId([0; 16]),
        name: "the host's model".into(),
        kind: DestinationKind::ModelProvider {
            fallback: false,
            speech_or_realtime: false,
        },
        placement: Placement::Service {
            operator: Some(host.clone()),
            infrastructure: None,
        },
    };
    model.id = model.expected_id().unwrap();
    let id = team
        .bob
        .endpoint
        .publish_gateway_inventory(destination, vec![model], [host].into())
        .await
        .unwrap();
    let seq = team.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(alice, || async {
        alice.space_info(destination).await.unwrap().cursor >= seq
    })
    .await;
    let label = alice.space_info(destination).await.unwrap().label_text;
    assert!(label.contains("host-operated the host's model"), "{label}");
    refused(
        a.call::<ops::MessageCrossPost>(&copy(112)).await,
        Outcome::PolicyDenied,
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_explicit_separately_approved_export_outlives_source_burn() {
    approved_copy(true).await;
}

async fn approved_copy(separate_export: bool) {
    let team = Team::new().await;
    let destination = team
        .alice
        .endpoint
        .create_space(team.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&team.pki, &team.alice, &team.a, &team.bob, destination).await;
    let destination_info = team.alice.endpoint.space_info(destination).await.unwrap();
    let id = team
        .alice
        .endpoint
        .publish_derivative_consent(team.space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let mut compose = Compose::new(
        team.space,
        team.thread,
        Payload::Text(TextPayload {
            text: "explicitly selected source".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
    let id = team.alice.endpoint.send(compose).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let source = team.alice.endpoint.sent_ref(id).await.unwrap();
    team.settle().await;
    let (a, b) = team.sockets().await;
    let input = MessageCopyRequest {
        separate_export,
        sources: vec![source],
        destination,
        thread: Some(destination_info.main_thread),
        idempotency_key: RequestId::from_bytes([109; 16]),
    };
    // A role-level declassify right and author opt-in do not grant an arbitrary audience.
    refused(
        a.call::<ops::MessageCrossPost>(&input).await,
        Outcome::PolicyDenied,
    );
    refused(
        b.call::<ops::MessageCrossPost>(&input).await,
        Outcome::PolicyDenied,
    );
    let id = team
        .alice
        .endpoint
        .publish_authority(
            team.space,
            team.alice.principal,
            AuthorityRules {
                export_grants: vec![rtk_sdk::ExportGrant {
                    right: Right::new("declassify").unwrap(),
                    source_thread: Some(team.thread),
                    destination,
                    audience: destination_info.members,
                    issued_at: team.pki.now(),
                    expiry: team.pki.now().saturating_add(DurationMs::from_mins(30)),
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let proposal = match a.call::<ops::MessageCrossPost>(&input).await.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(proposal),
            result: None,
            ..
        } => proposal,
        reply => panic!("the disclosure needs a human approval: {reply:?}"),
    };
    assert!(
        team.bob
            .endpoint
            .history(destination)
            .await
            .unwrap()
            .iter()
            .all(|entry| entry.kind != rtk_types::Kind::External),
        "the ceremony proposal never exposes the selected content"
    );
    team.alice
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, team.pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let rendered = team.alice.endpoint.proposal(proposal).await.unwrap();
    assert_eq!(
        rendered.text.contains("may outlive the source"),
        separate_export
    );
    // Even with the right code the shared shell can only decline (§25 F1).
    let decide = async |code| {
        rtkd_core::api::decide_locally(
            &a._directory.path().join("api.sock"),
            nix::unistd::geteuid().as_raw(),
            &a.authorization,
            proposal,
            &rtkd_core::ceremony::ShellDecision {
                code,
                decline: false,
                key: None,
                given: None,
            },
        )
        .await
        .unwrap()
    };
    let shown = decide(None).await;
    let prompt = shown["reply"]["reason"].as_str().unwrap();
    assert!(prompt.contains("Here you can only decline it."));
    let code = prompt.rsplit_once("Code: ").unwrap().1.trim();
    let refused_here = decide(Some(code.to_owned())).await;
    assert_eq!(refused_here["reply"]["outcome"], "separation-required");
    let reason = refused_here["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("a device of theirs that no agent can reach"));
    assert!(reason.contains("rtkd device confirm"));
    let confirmation = team
        .alice
        .endpoint
        .confirm_proposal(
            rendered.proposal.clone(),
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let id = team
        .alice
        .endpoint
        .approve_with_ceremony(proposal, confirmation)
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let still_pending = a.call::<ops::MessageCrossPost>(&input).await;
    assert!(
        matches!(
            still_pending.reply,
            Reply::Reported {
                outcome: Outcome::CeremonyRequired,
                ..
            }
        ),
        "the requester cannot satisfy the other-member approval threshold itself"
    );
    team.settle().await;
    let decision: rtk_sdk::TypedDecision =
        rtk_codec::from_slice(&rendered.proposal.decision).unwrap();
    let rtk_sdk::TypedDecision::HumanApproval(decision) = decision else {
        panic!("approval decision");
    };
    let request = decision.approval.request_id;
    let request = team
        .bob
        .endpoint
        .approval_request(team.space, request)
        .await
        .unwrap();
    let bob_proposal = match team
        .bob
        .endpoint
        .approve(
            request,
            rtk_proto::ApprovalDecision::Approve,
            team.pki.now().saturating_add(DurationMs::from_mins(10)),
        )
        .await
        .unwrap_err()
    {
        rtk_sdk::SdkError::CeremonyRequired(proposal) => proposal,
        error => panic!("other-member ceremony: {error:?}"),
    };
    team.bob
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, team.pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let bob_rendered = team.bob.endpoint.proposal(bob_proposal).await.unwrap();
    let confirmation = team
        .bob
        .endpoint
        .confirm_proposal(
            bob_rendered.proposal,
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let id = team
        .bob
        .endpoint
        .approve_with_ceremony(bob_proposal, confirmation)
        .await
        .unwrap();
    let seq = team.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor
            >= seq
    })
    .await;
    let sent = completed(a.call::<ops::MessageCrossPost>(&input).await);
    assert_eq!(sent.len(), 1);
    let copy = sent[0].message;
    assert_eq!(copy.space, destination);
    eventually(&team.bob.endpoint, || async {
        team.bob
            .endpoint
            .space_info(destination)
            .await
            .unwrap()
            .cursor
            >= copy.seq
    })
    .await;
    let content = team.bob.endpoint.derived_content(copy).await.unwrap();
    assert_eq!(content.manifest.statement.selection.sources, vec![source]);
    assert!(
        matches!(&content.payloads[0], Payload::Text(text) if text.text == "explicitly selected source")
    );
    assert_eq!(
        content.manifest.statement.selection.separate_export,
        separate_export
    );
    assert_eq!(
        content.manifest.statement.binding.is_none(),
        separate_export
    );
    if separate_export {
        assert!(content.manifest.statement.declassified);
        let request = team.alice.endpoint.request_burn(source).await.unwrap();
        team.a.burn(request).await.unwrap();
        eventually(&team.bob.endpoint, || async {
            team.bob.endpoint.body(source).await.is_err()
        })
        .await;
        let kept = team.bob.endpoint.derived_content(copy).await.unwrap();
        assert!(
            matches!(&kept.payloads[0], Payload::Text(text) if text.text == "explicitly selected source")
        );
    }
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

/// `member`'s human approves `request` in a ceremony confirmed on a separate device.
async fn approve(
    team: &Team,
    member: &Member,
    client: &BrokerClient,
    space: SpaceId,
    request: RequestId,
) {
    member
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, team.pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let ask = member
        .endpoint
        .approval_request(space, request)
        .await
        .unwrap();
    let until = team.pki.now().saturating_add(DurationMs::from_mins(10));
    let proposal = match member
        .endpoint
        .approve(ask, rtk_proto::ApprovalDecision::Approve, until)
        .await
        .unwrap_err()
    {
        rtk_sdk::SdkError::CeremonyRequired(proposal) => proposal,
        error => panic!("a ceremony: {error:?}"),
    };
    let rendered = member.endpoint.proposal(proposal).await.unwrap();
    let confirmation = member
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let id = member
        .endpoint
        .approve_with_ceremony(proposal, confirmation)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
}

/// PRD §3.5, §3.7, §6.6: a sealed space's message reaches a transparent one only as a
/// declassification, in the open, with a mark on the source that stays. A host-confidential space
/// cannot do it at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cross_post_into_a_transparent_space_is_declassified_and_marked_for_good() {
    transparent_copy(false, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moderator_of_the_destination_carries_a_verified_burn_without_the_projector() {
    transparent_copy(true, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_destination_reader_can_finish_only_the_precommitted_source_burn() {
    transparent_copy(true, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_projection_file_survives_an_owner_delete() {
    transparent_copy(true, true, true).await;
}

async fn transparent_copy(moderator: bool, reader: bool, direct: bool) {
    // A burn takes the real broker: the one in memory knows none.
    use rtk_env::Clock;
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()));
    let team = if reader {
        Team::native_pki(None, Pki::new(clock.clone())).await
    } else {
        Team::native().await
    };
    let sealed = team
        .alice
        .endpoint
        .create_space(
            team.pki.template(SpaceTemplate::Community),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    join_native(&team.alice, &team.a, &team.bob, sealed).await;
    let forum = team
        .alice
        .endpoint
        .create_space(team.pki.template(SpaceTemplate::Forum), SpaceKind::Group)
        .await
        .unwrap();
    join_native(&team.alice, &team.a, &team.bob, forum).await;
    let destination = team.alice.endpoint.space_info(forum).await.unwrap();
    let (a, b) = team.sockets().await;
    let mut copies = Vec::new();
    // `team.space` is held to the host-confidential label; the community space is not.
    for (n, source) in [team.space, sealed].into_iter().enumerate() {
        let thread = team
            .alice
            .endpoint
            .space_info(source)
            .await
            .unwrap()
            .main_thread;
        let id = team
            .alice
            .endpoint
            .publish_derivative_consent(source, rtk_proto::DerivativeValue::Allow)
            .await
            .unwrap();
        team.a.wait_accepted(id, WAIT).await.unwrap();
        let mut compose = Compose::new(
            source,
            thread,
            Payload::Text(TextPayload {
                text: "said among ourselves".into(),
                supersedes: None,
            }),
        );
        compose.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
        if reader && source == sealed {
            compose.attachments.push(
                team.alice
                    .endpoint
                    .prepare_attachment(
                        source,
                        std::io::Cursor::new(b"projected file".to_vec()),
                        "copy.txt".into(),
                        "text/plain".into(),
                        1024,
                        team.a.as_ref(),
                    )
                    .await
                    .unwrap(),
            );
        }
        let id = team.alice.endpoint.send(compose).await.unwrap();
        let seq = team.a.wait_accepted(id, WAIT).await.unwrap();
        let message = team.alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&team.bob.endpoint, || async {
            team.bob.endpoint.space_info(source).await.unwrap().cursor >= seq
        })
        .await;
        let rules = |host_exports| AuthorityRules {
            host_exports,
            export_grants: vec![rtk_sdk::ExportGrant {
                right: Right::new("declassify").unwrap(),
                source_thread: Some(thread),
                destination: forum,
                audience: destination.members.clone(),
                issued_at: team.pki.now(),
                expiry: team.pki.now().saturating_add(DurationMs::from_mins(30)),
            }],
            ..Default::default()
        };
        // A grant to declassify is not enough: the space has to allow host-readable exports.
        let id = team
            .alice
            .endpoint
            .publish_authority(source, team.alice.principal, rules(false))
            .await
            .unwrap();
        team.a.wait_accepted(id, WAIT).await.unwrap();
        let input = MessageCopyRequest {
            separate_export: false,
            sources: vec![message],
            destination: forum,
            thread: Some(destination.main_thread),
            idempotency_key: RequestId::from_bytes([120 + n as u8; 16]),
        };
        refused(
            a.call::<ops::MessageCrossPost>(&input).await,
            Outcome::PolicyDenied,
        );
        let exports = team
            .alice
            .endpoint
            .publish_authority(source, team.alice.principal, rules(true))
            .await;
        copies.push((source, input, exports));
    }
    let (source, _, exports) = copies.remove(0);
    assert_eq!(
        rtk_types::HasOutcome::outcome(&exports.unwrap_err()),
        Outcome::PolicyDenied,
        "a host-confidential space cannot allow it"
    );
    let untouched = team.alice.endpoint.space_info(source).await.unwrap();
    assert!(
        !untouched.label_text.contains("1 host-readable disclosure"),
        "{}",
        untouched.label_text
    );

    let (source, input, exports) = copies.remove(0);
    let seq = team.a.wait_accepted(exports.unwrap(), WAIT).await.unwrap();
    eventually(&team.bob.endpoint, || async {
        team.bob.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    // The space's state and keys are never copied, whatever their sender allows.
    let mut state = Compose::new(
        source,
        team.alice
            .endpoint
            .space_info(source)
            .await
            .unwrap()
            .main_thread,
        Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "example.space-key".into(),
            body: vec![7; 32],
        }),
    );
    state.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
    let id = team.alice.endpoint.send(state).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let state = MessageCopyRequest {
        separate_export: false,
        sources: vec![team.alice.endpoint.sent_ref(id).await.unwrap()],
        idempotency_key: RequestId::from_bytes([130; 16]),
        ..input.clone()
    };
    refused(
        a.call::<ops::MessageCrossPost>(&state).await,
        Outcome::PolicyDenied,
    );
    let proposal = match a.call::<ops::MessageCrossPost>(&input).await.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(proposal),
            ..
        } => proposal,
        reply => panic!("a declassification needs a human approval: {reply:?}"),
    };
    let rendered = team.alice.endpoint.proposal(proposal).await.unwrap();
    let decision: rtk_sdk::TypedDecision =
        rtk_codec::from_slice(&rendered.proposal.decision).unwrap();
    let rtk_sdk::TypedDecision::HumanApproval(decision) = decision else {
        panic!("approval decision");
    };
    let request = decision.approval.request_id;
    eventually(&team.bob.endpoint, || async {
        team.bob
            .endpoint
            .approval_request(source, request)
            .await
            .is_ok()
    })
    .await;
    approve(&team, &team.bob, &team.b, source, request).await;
    let copy = tokio::time::timeout(WAIT, async {
        loop {
            if let Reply::Completed { result } = a.call::<ops::MessageCrossPost>(&input).await.reply
            {
                break result[0].message;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the approved copy is sent");
    assert_eq!(copy.space, forum);
    eventually(&team.bob.endpoint, || async {
        team.bob.endpoint.space_info(forum).await.unwrap().cursor >= copy.seq
    })
    .await;
    let view = completed(
        b.call::<ops::MessageRead>(&MessageRequest { message: copy })
            .await,
    );
    assert_eq!(view.text.as_deref(), Some("said among ourselves"));
    assert_eq!(view.host_readable, Some(true));
    // In the open the copy names neither where it came from nor who is there. The members know.
    let body = team.bob.endpoint.body(copy).await.unwrap();
    let Payload::External(public) = &body.payload else {
        panic!("a copy: {body:?}");
    };
    let file = body.attachments.first().map(|a| a.ciphertext_hash);
    if reader {
        use rtk_sdk::BlobTransport;
        assert!(team.b.get_for(copy, file.unwrap(), 0).await.is_ok());
    }
    let shown = rtk_codec::to_vec(public).unwrap();
    let names = |id: &str| shown.windows(id.len()).any(|part| part == id.as_bytes());
    assert!(!names(&source.to_string()));
    assert!(!names(&team.alice.principal.to_string()));
    assert!(!names(&team.bob.principal.to_string()));
    assert!(names(&forum.to_string()), "identifiers are written out");
    assert!(body.lineage.derived_from.is_empty());
    eventually(&team.bob.endpoint, || async {
        let told = team.bob.endpoint.projection_manifest(copy).await.unwrap();
        told.statement.selection.sources == input.sources
            && told
                .statement
                .selection
                .audience
                .contains(&team.bob.principal)
    })
    .await;
    // The note that told them ends with the copy, and the copy with its source: nobody can say any
    // more what it was made from.
    let notes = async || {
        let mut notes = Vec::new();
        for entry in team.bob.endpoint.history(forum).await.unwrap() {
            if let Ok(body) = team.bob.endpoint.body(entry.message).await
                && let Payload::Control(rtk_proto::ControlPayload::Domain { name, .. }) =
                    body.payload
                && name == "rtk-sdk.copy-provenance"
            {
                notes.push(entry.message);
            }
        }
        notes
    };
    let told = notes().await;
    assert_eq!(told.len(), 1);
    assert!(told[0].seq > copy.seq, "there is no note before the copy");
    if moderator && !reader {
        for destination in [source, forum] {
            let mut rights = team
                .alice
                .endpoint
                .authority_view(destination, team.bob.principal)
                .await
                .unwrap()
                .rights;
            rights.insert(Right::new("burn").unwrap());
            let grant = team
                .alice
                .endpoint
                .publish_authority(
                    destination,
                    team.bob.principal,
                    AuthorityRules {
                        rights: Some(rights),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let seq = team.a.wait_accepted(grant, WAIT).await.unwrap();
            eventually(&team.bob.endpoint, || async {
                team.bob
                    .endpoint
                    .space_info(destination)
                    .await
                    .unwrap()
                    .cursor
                    >= seq
            })
            .await;
            team.alice
                .endpoint
                .align_broker_rights(&team.a, destination)
                .await
                .unwrap();
        }
    }
    // Both daemon runtimes drive automatic burns. Stop them before the
    // source changes, so only the chosen SDK client can carry the proof.
    a.close().await;
    b.close().await;
    let floor = async |duration| {
        let endpoint = &team.alice.endpoint;
        let generation = endpoint.space_info(forum).await.unwrap().policy_generation;
        let (change, _) = endpoint
            .change_space_policy(
                forum,
                generation,
                rtk_sdk::space_management::PolicyChange {
                    retention: rtk_types::RetentionClass::new(
                        duration,
                        Some(DurationMs::from_days(30)),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let seq = team.a.wait_accepted(change, WAIT).await.unwrap();
        eventually(&team.bob.endpoint, || async {
            team.bob.endpoint.space_info(forum).await.unwrap().cursor >= seq
        })
        .await;
        endpoint
            .publish_managed_policy(&team.a, forum)
            .await
            .unwrap();
    };
    if reader {
        use rtk_types::HasOutcome;
        assert_eq!(
            team.bob
                .endpoint
                .request_burn(copy)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        floor(DurationMs::from_mins(30)).await;
        if direct {
            use rtk_sdk::BlobTransport;
            assert_eq!(
                team.a
                    .request::<_, rtk_broker::wire::Accepted>(
                        &rtk_broker::blob::BlobDelete {
                            space: forum,
                            blob: file.unwrap(),
                        },
                        WAIT,
                    )
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::BurnConflictsRetentionFloor
            );
            assert!(team.b.get_for(copy, file.unwrap(), 0).await.is_ok());
        }
        // The destination reader has no subscription at the source when it burns.
        let owner = &team.alice.endpoint;
        // Only one commit is on its way at a time, and the daemon may still have one of its own.
        let removal = tokio::time::timeout(WAIT, async {
            loop {
                match owner.queue_native_removal(source, team.bob.device).await {
                    Err(error) if error.outcome() == Outcome::CasConflict => {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    removal => break removal.unwrap(),
                }
            }
        })
        .await
        .unwrap();
        team.a.flush();
        owner.commit_native_change(&team.a, removal).await.unwrap();
        eventually(owner, || async {
            !owner
                .space_info(source)
                .await
                .unwrap()
                .devices
                .contains(&team.bob.device)
        })
        .await;
        owner.burn_own_copy(input.sources[0]).await.unwrap();
        clock.advance(DurationMs::from_secs(65));
        assert_eq!(team.b.burn_copies().await.unwrap(), 0);
        assert!(team.bob.endpoint.body(copy).await.is_ok());
        team.bob.endpoint.message_facts(copy).await.unwrap();
        // A stale source must stop a bridge or notify disclosure even if the
        // destination is current. Only another signed source check reopens it.
        clock.advance(DurationMs::from_secs(901));
        assert_eq!(
            team.bob
                .endpoint
                .message_facts(copy)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyInputStale
        );
        assert_eq!(team.b.burn_copies().await.unwrap(), 0);
        team.bob.endpoint.message_facts(copy).await.unwrap();
        clock.advance(DurationMs::from_secs(3));
        team.a
            .burn(owner.request_burn(input.sources[0]).await.unwrap())
            .await
            .unwrap();
        team.a.stop().await.unwrap();
        assert_eq!(team.b.burn_copies().await.unwrap(), 0);
        clock.advance(DurationMs::from_secs(298));
    } else if moderator {
        team.a.stop().await.unwrap();
        assert_eq!(team.b.burn_copies().await.unwrap(), 0);
        assert!(
            team.bob
                .endpoint
                .message_tombstones(copy)
                .await
                .unwrap()
                .is_empty()
        );
        let request = team
            .bob
            .endpoint
            .request_burn(input.sources[0])
            .await
            .unwrap();
        team.b.burn(request).await.unwrap();
    } else {
        floor(DurationMs::from_hours(1)).await;
        let request = team
            .alice
            .endpoint
            .request_burn(input.sources[0])
            .await
            .unwrap();
        team.a.burn(request).await.unwrap();
    }
    // The copy's broker is asked as well: it would go on showing the words, and members who are
    // not in the source's space would keep them.
    let relay = if moderator { &team.b } else { &team.a };
    if reader {
        use rtk_sdk::BlobTransport;
        for _ in 0..4 {
            assert_eq!(relay.burn_copies().await.unwrap(), 0);
            clock.advance(DurationMs::from_secs(2));
        }
        assert!(
            team.bob
                .endpoint
                .message_tombstones(copy)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            team.bob.endpoint.erasure(copy).await.unwrap(),
            rtk_sdk::Erasure::Held
        );
        assert!(team.b.get_for(copy, file.unwrap(), 0).await.is_ok());
        clock.advance(DurationMs::from_secs(620));
        eventually(&team.bob.endpoint, || async {
            relay.burn_copies().await.unwrap() == 1
        })
        .await;
        assert!(
            team.bob
                .endpoint
                .message_tombstones(input.sources[0])
                .await
                .unwrap()
                .is_empty()
        );
    } else {
        eventually(&team.bob.endpoint, || async {
            !team
                .bob
                .endpoint
                .message_tombstones(input.sources[0])
                .await
                .unwrap()
                .is_empty()
        })
        .await;
        if !moderator {
            assert_eq!(relay.burn_copies().await.unwrap(), 0);
            assert!(
                team.alice
                    .endpoint
                    .message_disclosures(input.sources[0])
                    .await
                    .unwrap()
                    .limits
                    .iter()
                    .any(|line| line.contains("Projection deletion is pending"))
            );
            for endpoint in [&team.alice.endpoint, &team.bob.endpoint] {
                assert!(endpoint.body(copy).await.is_err());
                assert_eq!(
                    endpoint.erasure(copy).await.unwrap(),
                    rtk_sdk::Erasure::Held
                );
            }
            floor(DurationMs::ZERO).await;
            // The policy notification schedules a spread across devices.
            assert_eq!(relay.burn_copies().await.unwrap(), 0);
            eventually(&team.alice.endpoint, || async {
                relay.burn_copies().await.unwrap() == 1
            })
            .await;
        } else {
            assert_eq!(relay.burn_copies().await.unwrap(), 1);
        }
    }
    assert_eq!(relay.burn_copies().await.unwrap(), 0);
    let signer = if moderator {
        team.bob.device
    } else {
        team.alice.device
    };
    let endpoint = if moderator {
        &team.bob.endpoint
    } else {
        &team.alice.endpoint
    };
    eventually(endpoint, || async {
        !endpoint.message_tombstones(copy).await.unwrap().is_empty()
    })
    .await;
    let proofs = endpoint.message_tombstones(copy).await.unwrap();
    if reader {
        use rtk_sdk::BlobTransport;
        use rtk_types::HasOutcome;
        // The burn itself ended the copy's use of its file. Nobody named the file to the server.
        assert_eq!(
            team.b
                .get_for(copy, file.unwrap(), 0)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        let proof = &proofs[0].statement;
        let rtk_proto::BurnAuthorization::Projection(end) = &proof.burn_authorization else {
            panic!("expected a scoped projection burn")
        };
        assert_eq!(proof.signed_header.digest().unwrap(), copy.header_digest);
        assert!(end.authorizes(&proof.signed_header).is_ok());
        // A new sequencer's signature alone does not prove an appointment
        // to a reader with no access to the source quorum.
        let replacement = rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_seed([19; 32]),
            rtk_crypto::KeyClass::Broker,
        );
        let changed = rtk_proto::Signed::sign(
            rtk_proto::ProjectionEnd {
                sequencer: replacement.verifying_key(),
                ..end.answer.statement.clone()
            },
            &replacement,
        )
        .unwrap();
        assert!(changed.verify(&replacement.verifying_key()).is_ok());
        let changed = rtk_proto::ProjectionProof {
            answer: changed,
            opening: end.opening,
            handovers: Vec::new(),
        };
        assert!(changed.authorizes(&proof.signed_header).is_err());
        let mut other = proof.signed_header.clone();
        other.statement.request_id = RequestId::from_bytes([211; 16]);
        assert!(end.authorizes(&other).is_err());
    } else {
        assert!(
            proofs
                .iter()
                .any(|proof| matches!(&proof.statement.burn_authorization,
            rtk_proto::BurnAuthorization::Explicit(request) if request.statement.requester == signer))
        );
    }
    eventually(&team.bob.endpoint, || async {
        team.bob.endpoint.projection_manifest(copy).await.is_err()
    })
    .await;
    assert!(notes().await.is_empty());
    // The source keeps the mark, whatever is changed afterwards.
    for allowed in [true, false] {
        if moderator && !allowed {
            break;
        }
        if !allowed {
            let id = team
                .alice
                .endpoint
                .publish_authority(source, team.alice.principal, AuthorityRules::default())
                .await
                .unwrap();
            team.a.wait_accepted(id, WAIT).await.unwrap();
        }
        let info = team.alice.endpoint.space_info(source).await.unwrap();
        assert_ne!(info.label, rtk_types::ConfidentialityLabel::Transparent);
        assert!(
            info.label_text.contains("1 host-readable disclosure"),
            "{}",
            info.label_text
        );
    }
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

/// A recipient says `epoch-stale` of whatever it is asked, by a refusal or by a failed result, and the
/// server passes that on. Asked again, an effect outside would happen twice if somebody did it already.
/// So whoever asked reads that nobody knows, and is told to ask again only where nothing outside is
/// concerned (PRD §10.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_told_to_ask_for_an_effect_outside_again_whatever_a_recipient_says() {
    let team = Team::native().await;
    let (a, b) = team.sockets().await;
    let (alice, bob) = (&team.alice.endpoint, &team.bob.endpoint);
    let stale = rtk_proto::ResultStatus::Failed(Outcome::EpochStale);
    for (op, outside) in [(common::CHARGE_E2, true), ("send", false)] {
        for by_result in [false, true] {
            let (id, request) = alice
                .request(rtk_sdk::RequestSpec {
                    space: team.space,
                    thread: team.thread,
                    op: op.into(),
                    args: rtk_codec::to_vec(&17u32).unwrap(),
                    capability: alice
                        .grant_capability(
                            team.space,
                            alice.device_key(),
                            [Right::new(op).unwrap()].into(),
                            DurationMs::from_mins(30),
                        )
                        .await
                        .unwrap(),
                    deadline: team.pki.now().saturating_add(DurationMs::from_hours(1)),
                    parent: None,
                    audience: Audience::ThreadSubscribers,
                    wake: WakeLevel::None,
                    wake_targets: Default::default(),
                })
                .await
                .unwrap();
            team.a.wait_accepted(id, WAIT).await.unwrap();
            team.settle().await;
            let message = alice.sent_ref(id).await.unwrap();
            if by_result {
                let (space, thread) = (team.space, team.thread);
                let claim = bob.claim(space, thread, request, Generation(1)).await;
                team.b.wait_accepted(claim.unwrap(), WAIT).await.unwrap();
                let result = bob.send_result(space, thread, request, stale.clone(), Vec::new());
                let result = result.await.unwrap();
                team.b.wait_accepted(result, WAIT).await.unwrap();
            } else {
                bob.refuse(message, Outcome::EpochStale).await.unwrap();
            }
            eventually(alice, || async {
                let ended = alice.request_result(team.space, request).await.unwrap();
                ended.is_some() || alice.denial(message).await.unwrap().is_some()
            })
            .await;

            let space = team.space;
            let seen = completed(
                a.call::<ops::RequestGet>(&RequestRef { space, request })
                    .await,
            );
            let target = ExplainRequest {
                target: ExplainTarget::Request(request),
                diagram: true,
            };
            let explained = completed(a.call::<ops::Explain>(&target).await);
            let read = match outside {
                true => Outcome::OutcomeUnknown { reason: None },
                false => Outcome::EpochStale,
            };
            assert_eq!(seen.status.outcome, Some(read), "{op}, {by_result}");
            let words = [
                serde_json::to_string(&seen).unwrap(),
                serde_json::to_string(&explained).unwrap(),
            ];
            for words in &words {
                assert!(!outside || !words.contains("epoch-stale"), "{words}");
            }
            // A failed result is shown without advice.
            let advised = words[1].contains("and submit it again with a new key");
            assert_eq!(advised, !outside && !by_result, "{}", words[1]);
        }
    }
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
    if let ServiceBroker::Native { broker, .. } = team._broker {
        broker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_explanations_show_journaled_e2_and_uncertain_e3_without_opening_content() {
    use rtk_types::{EffectClass, HasOutcome};
    let team = Team::native().await;
    let ca = rtk_testkit::TestCa::new();
    let fake = rtk_testkit::ExternalFake::start(
        &ca,
        rtk_testkit::ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 86400),
        },
    )
    .await;
    let (a, b) = team.sockets().await;
    for (op, class, uncertain) in [
        (common::CHARGE_E2, EffectClass::E2, false),
        (common::NOTIFY_E3, EffectClass::E3, true),
    ] {
        let capability = team
            .alice
            .endpoint
            .grant_capability(
                team.space,
                team.alice.endpoint.device_key(),
                [Right::new(op).unwrap()].into(),
                DurationMs::from_mins(30),
            )
            .await
            .unwrap();
        let (id, request) = team
            .alice
            .endpoint
            .request(rtk_sdk::RequestSpec {
                space: team.space,
                thread: team.thread,
                op: op.into(),
                args: rtk_codec::to_vec(&17u32).unwrap(),
                capability,
                deadline: team.pki.now().saturating_add(DurationMs::from_hours(1)),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::None,
                wake_targets: Default::default(),
            })
            .await
            .unwrap();
        team.a.wait_accepted(id, WAIT).await.unwrap();
        team.settle().await;
        let runner = rtk_sdk::EffectRunner::new(team.bob.endpoint.clone());
        runner
            .claim(&team.b, team.space, request, Generation(1))
            .await
            .unwrap();
        if uncertain {
            fake.queue(rtk_testkit::Disposition::DropAfter);
        }
        let system = rtk_sdk::HttpSystem::new(
            common::loopback_network(
                &ca,
                team.pki.clock.clone(),
                &[common::port_of(&fake.effect_url())],
            ),
            rtk_net::Limits::default(),
            rtk_sdk::EffectTarget {
                effect_url: fake.effect_url(),
                lookup_url: (!uncertain).then(|| fake.outcome_url("")),
                declaration: rtk_sdk::ExternalDeclaration {
                    durable_external_keys: !uncertain,
                    external_lookup: !uncertain,
                    external_retention: if uncertain {
                        DurationMs::ZERO
                    } else {
                        DurationMs::from_days(30)
                    },
                    duplicate_tolerant: false,
                },
            },
        );
        let result = runner
            .run(&team.b, team.space, request, &system)
            .await
            .unwrap();
        if uncertain {
            assert!(matches!(
                result,
                rtk_sdk::EffectOutcome::OutcomeUnknown { .. }
            ));
        } else {
            assert!(matches!(result, rtk_sdk::EffectOutcome::Done { .. }));
        }
        assert_eq!(fake.counts().requests, if uncertain { 2 } else { 1 });
        let frame = team
            .a
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                "endpoint.evidence".into(),
                rtk_broker::endpoint_evidence::SyncRequest {
                    space: team.space,
                    nonce: [157; 32],
                    after: 0,
                },
            )
            .await
            .unwrap();
        let observed: rtk_broker::endpoint_evidence::EvidencePage =
            rtk_codec::from_slice(&frame.body).unwrap();
        assert!(
            observed.head.statement.head.position > 0,
            "native journal has no evidence"
        );
        assert!(observed.entries.iter().any(|entry| matches!(
            rtk_broker::endpoint_evidence::evidence_event(entry).unwrap(), Some(rtk_proto::EvidenceEvent::Attempt(attempt)) if attempt.record().statement.request_id == request
        )), "native journal has no request attempt");
        let sent = team.alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&team.alice.endpoint, || async {
            team.alice
                .endpoint
                .receipts(sent)
                .await
                .unwrap()
                .iter()
                .any(|receipt| receipt.kind() == rtk_proto::ReceiptKind::Validated)
        })
        .await;
        let sent_trace = completed(
            a.call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Message(sent),
                diagram: false,
            })
            .await,
        );
        let validation = sent_trace
            .receipts
            .iter()
            .find(|r| r.kind == "validated")
            .unwrap();
        assert!(
            sent_trace
                .lifecycle
                .iter()
                .any(|event| event.stage == TraceStage::Validated && event.at == validation.at)
        );
        // A recovery already in progress must still own its challenge and cursor
        // after independent live explanations, even if they finish concurrently.
        team.alice
            .endpoint
            .begin_evidence_replay(team.space)
            .await
            .unwrap();
        for api in [&a, &b] {
            let input = ExplainRequest {
                target: ExplainTarget::Request(request),
                diagram: true,
            };
            let explanations = tokio::join!(
                api.call::<ops::Explain>(&input),
                api.call::<ops::Explain>(&input),
                api.call::<ops::Explain>(&input),
            );
            for response in [explanations.0, explanations.1, explanations.2] {
                let explanation = completed(response);
                assert_eq!(
                    explanation.attempts.len(),
                    1,
                    "requester and executor must observe the journaled attempt"
                );
                assert_eq!(
                    explanation.attempts[0]
                        .record
                        .decode()
                        .unwrap()
                        .effect_class,
                    class
                );
                assert_eq!(explanation.outcomes.len(), 1);
                assert_eq!(
                    explanation.outcomes[0].decode().unwrap().status,
                    if uncertain {
                        rtk_proto::OutcomeStatus::Unknown
                    } else {
                        rtk_proto::OutcomeStatus::Done
                    }
                );
                assert!(explanation.detail.is_some() && explanation.mermaid.is_some());
                assert!(explanation.role_version.is_none());
                // The requester holds no named role, and that is known (§12.2).
                let detail = explanation.detail.as_ref().unwrap();
                assert_eq!(detail["sender_roles"], serde_json::json!([]));
                assert!(
                    !explanation
                        .unknown
                        .iter()
                        .any(|item| item.contains("role version"))
                );
                assert_eq!(
                    detail["authority_events"].as_array().unwrap().len(),
                    explanation.authority.len()
                );
                assert!(!explanation.authority.is_empty());
                assert!(
                    explanation
                        .authority
                        .iter()
                        .all(|head| Some(head.decode().unwrap().generation)
                            == explanation.generation)
                );
                assert_eq!(explanation.generation, Some(Generation(1)));
                assert!(
                    !serde_json::to_string(&explanation)
                        .unwrap()
                        .contains("ext_key")
                );
            }
        }
        let cursor = team
            .alice
            .endpoint
            .replay_evidence(team.space, Vec::new())
            .await
            .unwrap();
        assert_eq!(cursor.position, 0);
        team.a.synchronize_evidence(team.space).await.unwrap();
        let request_message = team.alice.endpoint.sent_ref(id).await.unwrap();
        let locator = team
            .bob
            .endpoint
            .create_locator_artifact(rtk_proto::LocatorTarget {
                space: team.space,
                kind: rtk_proto::LocatorKind::Request,
                seq: request_message.seq,
                header_digest: request_message.header_digest,
            })
            .await
            .unwrap();
        let located = completed(
            b.call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Locator(Rce::new(&locator).unwrap()),
                diagram: true,
            })
            .await,
        );
        assert_eq!(located.generation, Some(Generation(1)));
        if !uncertain {
            assert_eq!(
                team.bob
                    .endpoint
                    .progress_for_request(team.space, request, "closed".into())
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::Fenced
            );
        }
    }
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
    if let ServiceBroker::Native { broker, .. } = team._broker {
        broker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progress_after_the_observed_claim_lease_expires_is_fenced() {
    use rtk_env::Clock;
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()));
    let team = Team::with_pki(Pki::new(clock.clone())).await;
    let capability = team
        .alice
        .endpoint
        .grant_capability(
            team.space,
            team.alice.endpoint.device_key(),
            [Right::new(common::CHARGE_E2).unwrap()].into(),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = team
        .alice
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space: team.space,
            thread: team.thread,
            op: common::CHARGE_E2.into(),
            args: rtk_codec::to_vec(&1u32).unwrap(),
            capability,
            deadline: team.pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    rtk_sdk::EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    let (a, b) = team.sockets().await;
    clock.advance(DurationMs::from_mins(11));
    refused(
        b.call::<ops::ProgressSend>(&ProgressRequest {
            space: team.space,
            progress: rtk_proto::ProgressPayload {
                request,
                note: "expired".into(),
            },
        })
        .await,
        Outcome::Fenced,
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn introductions_require_membership_even_for_a_known_recipient_and_enter_only_the_airlock() {
    let team = Team::new().await;
    let id = team
        .bob
        .endpoint
        .publish_contact_consent(team.space)
        .await
        .unwrap();
    let through = team.b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor
            >= through
    })
    .await;
    let solo = team
        .alice
        .endpoint
        .create_space(team.pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let (a, b) = team.sockets().await;
    let input = IntroductionRequest {
        space: solo,
        recipient: team.bob.principal,
        subject: team.alice.principal,
        text: "a known principal is still outside this roster".into(),
    };
    refused(
        a.call::<ops::IntroductionSend>(&input).await,
        Outcome::NotVisible,
    );
    assert!(team.bob.endpoint.introductions().await.unwrap().is_empty());
    let input = IntroductionRequest {
        space: team.space,
        ..input
    };
    refused(
        a.call::<ops::IntroductionSend>(&input).await,
        Outcome::DurablyQueued,
    );
    eventually(&team.bob.endpoint, || async {
        !team.bob.endpoint.introductions().await.unwrap().is_empty()
    })
    .await;
    let introductions = team.bob.endpoint.introductions().await.unwrap();
    assert_eq!(introductions.len(), 1);
    assert_eq!(introductions[0].note, input.text);
    assert_eq!(introductions[0].subject, team.alice.principal);
    assert_eq!(introductions[0].sender, team.alice.principal);
    assert!(
        team.bob
            .endpoint
            .inbox_entry(introductions[0].message)
            .await
            .unwrap()
            .is_none()
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_request_and_webhook_explanations_show_only_the_authorized_declared_metadata() {
    let team = Team::new().await;
    let listed = team
        .alice
        .endpoint
        .create_space(team.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let id = team
        .alice
        .endpoint
        .publish_admission_receiver(listed)
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let id = team
        .alice
        .endpoint
        .rotate_admission_key(listed)
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let key = team
        .alice
        .endpoint
        .admission_public_key(listed)
        .await
        .unwrap();
    let request = RequestId::from_bytes([81; 16]);
    let private_note = "an admission note is never a diagnostic display field";
    let sealed = team
        .bob
        .endpoint
        .prepare_join_request_with_key(listed, request, key, private_note.into())
        .await
        .unwrap();
    team.alice
        .endpoint
        .receive_join_request(sealed)
        .await
        .unwrap();
    let declaration = publish_member_webhook(&team).await;
    let registration = declaration.registration.id;
    let mut expired = declaration.clone();
    expired.registration.id = rtk_types::RegistrationId::from_bytes([83; 16]);
    expired.registration.expires = team.pki.now();
    let mut wrong_device = declaration.clone();
    wrong_device.registration.device = team.bob.device;
    wrong_device.registration.sink_generation = Generation(2);
    for other in [&expired, &wrong_device] {
        let id = team
            .alice
            .endpoint
            .send(Compose::new(
                team.space,
                team.thread,
                Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: "webhook-declared".into(),
                    body: rtk_codec::to_vec(other).unwrap(),
                }),
            ))
            .await
            .unwrap();
        team.a.wait_accepted(id, WAIT).await.unwrap();
    }
    team.settle().await;
    let (a, b) = team.sockets().await;
    let lookup = RegistrationRequest { registration };
    let view = completed(a.call::<ops::WebhookGet>(&lookup).await);
    assert_eq!(view.state, WebhookState::PendingChallenge);
    assert_eq!(view.scope, ExternalEffectScope::Notify);
    assert_eq!(view.stance, WebhookStance::E3AtMostOnce);
    assert_eq!(
        view.sink_url.as_deref(),
        Some("https://example.org/member-delivery")
    );
    assert_eq!(view.generation, Generation(1));
    let member = completed(b.call::<ops::WebhookGet>(&lookup).await);
    assert_eq!(member.sink_url, None);
    assert_eq!(member.kind, WebhookKind::MemberDelivery);
    let mut query = PageRequest {
        space: Some(team.space),
        cursor: None,
        limit: 1,
    };
    let first = completed(a.call::<ops::WebhookList>(&query).await);
    assert_eq!(first.items, [view]);
    assert_eq!(first.next_cursor.as_deref(), Some("1"));
    query.cursor = first.next_cursor;
    let second = completed(a.call::<ops::WebhookList>(&query).await);
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].registration, expired.registration.id);
    assert_eq!(second.items[0].state, WebhookState::Removed);
    assert!(second.next_cursor.is_none());
    query.space = Some(listed);
    query.cursor = None;
    assert!(
        completed(a.call::<ops::WebhookList>(&query).await)
            .items
            .is_empty()
    );
    query.cursor = Some("bad".into());
    refused(a.call::<ops::WebhookList>(&query).await, Outcome::Malformed);
    let joined = completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::JoinRequest(request),
            diagram: true,
        })
        .await,
    );
    assert_eq!(
        joined.detail.as_ref().unwrap()["join-request"]["requester"],
        serde_json::json!(team.bob.principal)
    );
    assert_eq!(
        joined.detail.as_ref().unwrap()["join-request"]["status"],
        "pending"
    );
    assert!(joined.mermaid.is_some());
    assert!(
        !serde_json::to_string(&joined)
            .unwrap()
            .contains(private_note)
    );
    refused(
        b.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::JoinRequest(request),
            diagram: false,
        })
        .await,
        Outcome::NotAdmitted,
    );
    let webhook = completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Webhook(registration),
            diagram: true,
        })
        .await,
    );
    assert!(webhook.unknown.iter().any(|item| item == "notice history"));
    let trace = webhook.registration.unwrap();
    assert_eq!(
        trace.kind,
        Some(RegistrationKind::Webhook(WebhookKind::MemberDelivery))
    );
    assert_eq!(trace.declaration, "https://example.org");
    assert!(!trace.revoked);
    assert!(webhook.mermaid.is_some());
    assert_eq!(
        webhook.detail.unwrap()["expiry"],
        serde_json::json!(declaration.registration.expires)
    );
    let outsider = Member::enroll(&team.pki, 6583, PrincipalKind::Human).await;
    let outsider_broker = Arc::new(BrokerClient::start(
        outsider.endpoint.clone(),
        team.memory_connector(),
    ));
    outsider_broker.connected(WAIT).await.unwrap();
    let outsider_api = Socket::start(
        outsider.endpoint.clone(),
        outsider_broker.clone(),
        &team.pki,
    )
    .await;
    refused(
        outsider_api.call::<ops::WebhookGet>(&lookup).await,
        Outcome::NotFound,
    );
    assert!(
        completed(
            outsider_api
                .call::<ops::WebhookList>(&PageRequest::default())
                .await
        )
        .items
        .is_empty()
    );
    refused(
        outsider_api
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Webhook(registration),
                diagram: true,
            })
            .await,
        Outcome::NotFound,
    );
    outsider_api.close().await;
    close_broker_client(outsider_broker).await;
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_revoke_reports_whether_it_preceded_the_journal_commit_point() {
    let team = Team::new().await;
    let carol = Member::enroll(&team.pki, 6503, PrincipalKind::Human).await;
    introduce(&team.alice, &carol).await;
    introduce(&team.bob, &carol).await;
    let c = Arc::new(BrokerClient::start(
        carol.endpoint.clone(),
        team.memory_connector(),
    ));
    c.connected(WAIT).await.unwrap();
    join(&team.pki, &team.alice, &team.a, &carol, team.space).await;
    team.settle().await;
    let changes = team
        .bob
        .endpoint
        .membership_changes(team.space)
        .await
        .unwrap();
    if let Some(proposal) = changes.proposal {
        use rtk_crypto::KeyStore;
        let confirmation = rtk_proto::Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: rtk_proto::CeremonyDecision::Confirm,
                rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
                channel: rtk_proto::CeremonyChannel::SeparateDevice,
                device: team.bob.device,
                confirmed_at: team.pki.now(),
            },
            &team
                .bob
                .keystore
                .signing_key(rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        team.bob
            .endpoint
            .acknowledge_membership(team.space, Some(confirmation))
            .await
            .unwrap();
    }
    let (a, b) = team.sockets().await;
    let api = Socket::start(carol.endpoint.clone(), c.clone(), &team.pki).await;
    let ca = rtk_testkit::TestCa::new();
    let fake = rtk_testkit::ExternalFake::start(
        &ca,
        rtk_testkit::ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 86400),
        },
    )
    .await;
    let system = rtk_sdk::HttpSystem::new(
        common::loopback_network(
            &ca,
            team.pki.clock.clone(),
            &[common::port_of(&fake.effect_url())],
        ),
        rtk_net::Limits::default(),
        rtk_sdk::EffectTarget {
            effect_url: fake.effect_url(),
            lookup_url: Some(fake.outcome_url("")),
            declaration: rtk_sdk::ExternalDeclaration {
                durable_external_keys: true,
                external_lookup: true,
                external_retention: DurationMs::from_days(30),
                duplicate_tolerant: false,
            },
        },
    );
    for after_commit in [false, true] {
        let capability = team
            .alice
            .endpoint
            .grant_capability(
                team.space,
                team.alice.endpoint.device_key(),
                [Right::new(common::DEPLOY_E2).unwrap()].into(),
                DurationMs::from_mins(30),
            )
            .await
            .unwrap();
        let (id, request) = team
            .alice
            .endpoint
            .request(rtk_sdk::RequestSpec {
                space: team.space,
                thread: team.thread,
                op: common::DEPLOY_E2.into(),
                args: rtk_codec::to_vec(&17u32).unwrap(),
                capability,
                deadline: team.pki.now().saturating_add(DurationMs::from_hours(1)),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::None,
                wake_targets: Default::default(),
            })
            .await
            .unwrap();
        let through = team.a.wait_accepted(id, WAIT).await.unwrap();
        for endpoint in [&team.bob.endpoint, &carol.endpoint] {
            eventually(endpoint, || async {
                endpoint.space_info(team.space).await.unwrap().cursor >= through
            })
            .await;
        }
        let runner = rtk_sdk::EffectRunner::new(team.bob.endpoint.clone());
        runner
            .claim(&team.b, team.space, request, Generation(1))
            .await
            .unwrap();
        let ask = carol
            .endpoint
            .approval_request(team.space, request)
            .await
            .unwrap();
        let id = carol
            .endpoint
            .approve(
                ask,
                rtk_proto::ApprovalDecision::Approve,
                team.pki.now().saturating_add(DurationMs::from_mins(10)),
            )
            .await
            .unwrap();
        let through = c.wait_accepted(id, WAIT).await.unwrap();
        let message = carol.endpoint.sent_ref(id).await.unwrap();
        eventually(&team.bob.endpoint, || async {
            team.bob
                .endpoint
                .space_info(team.space)
                .await
                .unwrap()
                .cursor
                >= through
        })
        .await;
        refused(
            b.call::<ops::ApprovalRevoke>(&MessageRequest { message })
                .await,
            Outcome::PolicyDenied,
        );
        if after_commit {
            assert!(matches!(
                runner
                    .run(&team.b, team.space, request, &system)
                    .await
                    .unwrap(),
                rtk_sdk::EffectOutcome::Done { .. }
            ));
        }
        let revoked = completed(
            api.call::<ops::ApprovalRevoke>(&MessageRequest { message })
                .await,
        );
        assert_eq!(revoked.stopped, !after_commit);
        if !after_commit {
            let through = carol.endpoint.space_info(team.space).await.unwrap().cursor;
            eventually(&team.bob.endpoint, || async {
                team.bob
                    .endpoint
                    .space_info(team.space)
                    .await
                    .unwrap()
                    .cursor
                    >= through
            })
            .await;
            use rtk_types::HasOutcome;
            assert_eq!(
                runner
                    .run(&team.b, team.space, request, &system)
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyDenied
            );
            assert_eq!(fake.counts().requests, 0);
        }
    }
    assert_eq!(fake.counts().requests, 1);
    a.close().await;
    b.close().await;
    api.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
    close_broker_client(c).await;
}

async fn publish_member_webhook(team: &Team) -> rtk_webhooks::records::Declared {
    let registration = rtk_types::RegistrationId::from_bytes([82; 16]);
    let capability = team
        .alice
        .endpoint
        .grant_capability(
            team.space,
            team.alice.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    let declaration = rtk_webhooks::records::Declared {
        registration: rtk_webhooks::registration::Config {
            id: registration,
            kind: rtk_webhooks::registration::Kind::MemberDelivery,
            registrant: team.alice.principal,
            device: team.alice.device,
            space: team.space,
            operator: None,
            infrastructure: None,
            space_handle: "diagnostics fixture".into(),
            sink_url: "https://example.org/member-delivery".into(),
            sink_generation: Generation(1),
            capability,
            scope: rtk_webhooks::registration::EffectScope::Notify,
            stance: rtk_webhooks::registration::Stance::AtMostOnce,
            selector: "all".into(),
            expires: team.pki.now().saturating_add(DurationMs::from_mins(20)),
            signing_mode: rtk_webhooks::SigningMode::Ed25519,
        },
        approval_text: "ciphertext delivery to this device".into(),
        internal_exception: None,
    };
    let id = team
        .alice
        .endpoint
        .send(Compose::new(
            team.space,
            team.thread,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "webhook-declared".into(),
                body: rtk_codec::to_vec(&declaration).unwrap(),
            }),
        ))
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    declaration
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webhook_removal_checks_owner_and_kind_and_returns_the_durable_head() {
    let team = Team::native().await;
    let ServiceBroker::Native { broker, .. } = &team._broker else {
        unreachable!()
    };
    let registration = publish_member_webhook(&team).await.registration.id;
    let authority = broker.authority();
    let kind = rtk_proto::RegistrationKind::Webhook;
    let declared = authority
        .declare_registration(team.space, registration, kind, team.alice.principal)
        .await
        .unwrap();
    team.settle().await;
    let (a, b) = team.sockets().await;
    let lookup = RegistrationRequest { registration };
    refused(
        b.call::<ops::WebhookRemove>(&lookup).await,
        Outcome::PolicyDenied,
    );
    let wrong_kind = team
        .a
        .request::<_, rtk_broker::wire::NotifyRemoved>(
            &rtk_broker::wire::NotifyRemove {
                space: team.space,
                registration,
            },
            WAIT,
        )
        .await
        .unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&wrong_kind),
        Outcome::PolicyDenied
    );
    assert_eq!(
        authority
            .registration_removed(team.space, registration)
            .await
            .unwrap(),
        None
    );
    let committed = completed(a.call::<ops::WebhookRemove>(&lookup).await);
    assert!(committed.seq.0 > declared.position);
    assert_eq!(
        authority
            .registration_removed(team.space, registration)
            .await
            .unwrap(),
        Some(kind)
    );
    let head = authority
        .committed(rtk_proto::Scope::Space(team.space), committed.seq.0 - 1, 1)
        .await
        .unwrap();
    assert_eq!(head[0].head.generation, committed.generation);
    assert_eq!(head[0].head.position, committed.seq.0);
    let id = team
        .alice
        .endpoint
        .send_text(team.space, team.thread, "after removal".into())
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let message = team.alice.endpoint.sent_ref(id).await.unwrap();
    for target in [
        ExplainTarget::Message(message),
        ExplainTarget::Wake(message),
    ] {
        let result = completed(
            a.call::<ops::Explain>(&ExplainRequest {
                target,
                diagram: true,
            })
            .await,
        );
        let index = result
            .authority
            .iter()
            .position(|item| item.decode().unwrap() == head[0].head)
            .unwrap();
        assert_eq!(
            result.detail.unwrap()["authority_events"][index],
            serde_json::json!({"position":committed.seq.0,"generation":committed.generation,"category":"registration-removal"})
        );
    }
    assert_eq!(
        completed(a.call::<ops::WebhookRemove>(&lookup).await),
        committed
    );
    assert_eq!(
        completed(b.call::<ops::WebhookGet>(&lookup).await).state,
        WebhookState::Removed
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
    if let ServiceBroker::Native { broker, .. } = team._broker {
        broker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webhook_registration_and_preflight_refuse_missing_rights_without_contacting_the_sink() {
    let ca = rtk_testkit::TestCa::new();
    let sink = rtk_testkit::WebhookSink::start(&ca).await;
    let network = common::loopback_network(
        &ca,
        Arc::new(rtk_env::SystemClock),
        &[common::port_of(&sink.url())],
    );
    let team = Team::native_with_network(Some(network)).await;
    let (a, b) = team.sockets().await;
    let before = team.bob.endpoint.history(team.space).await.unwrap().len();
    for kind in [WebhookKind::Ping, WebhookKind::Egress, WebhookKind::Ingest] {
        let request = WebhookRegisterRequest {
            include: Vec::new(),
            operator: None,
            infrastructure: None,
            signing_handle: None,
            space: team.space,
            kind,
            sink_url: Some(sink.url()),
            device: None,
            selector: None,
            expiry: None,
            scope: ExternalEffectScope::Notify,
            stance: WebhookStance::DuplicateTolerant,
            signing: WebhookSigning::Ed25519,
            ingest: None,
            approval: None,
            age_recipient: None,
        };
        let preview = b
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::Webhook(request.clone()),
                cached_only: true,
            })
            .await;
        let Reply::Reported {
            outcome: Outcome::PolicyDenied,
            result: Some(report),
            ..
        } = preview.reply
        else {
            panic!("expected denial with snapshot: {:?}", preview.reply)
        };
        assert_ne!(report.snapshot.0, [0; 32]);
        assert_eq!(
            report.registration.unwrap().forbidding_rule.as_deref(),
            Some("webhook registration authority")
        );
        refused(
            b.call::<ops::WebhookRegister>(&request).await,
            Outcome::PolicyDenied,
        );
    }
    assert!(sink.deliveries().is_empty());
    assert!(
        completed(b.call::<ops::WebhookList>(&page(team.space)).await)
            .items
            .is_empty()
    );
    assert_eq!(
        team.bob.endpoint.history(team.space).await.unwrap().len(),
        before
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
    if let ServiceBroker::Native { broker, .. } = team._broker {
        broker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verified_member_transport_receives_the_offline_devices_signed_frame() {
    use rtk_webhooks::member::{DeliveryProof, SessionBinding, verify_request};
    let ca = rtk_testkit::TestCa::new();
    let sink = rtk_testkit::WebhookSink::start(&ca).await;
    let network = common::loopback_network(
        &ca,
        Arc::new(rtk_env::SystemClock),
        &[common::port_of(&sink.url())],
    );
    let team = Team::native_with_network(Some(network)).await;
    let (a, b) = team.sockets().await;
    let mut request = WebhookRegisterRequest {
        include: Vec::new(),
        operator: None,
        infrastructure: None,
        signing_handle: None,
        space: team.space,
        kind: WebhookKind::MemberDelivery,
        sink_url: Some(sink.url()),
        device: Some(team.bob.device),
        selector: None,
        expiry: None,
        scope: ExternalEffectScope::Notify,
        stance: WebhookStance::E3AtMostOnce,
        signing: WebhookSigning::Ed25519,
        ingest: None,
        approval: None,
        age_recipient: None,
    };
    refused(
        a.call::<ops::WebhookRegister>(&request).await,
        Outcome::PolicyDenied,
    );
    assert!(sink.deliveries().is_empty());
    request.device = Some(team.alice.device);
    let first = completed(a.call::<ops::WebhookRegister>(&request).await);
    assert_eq!(first.state, WebhookState::PendingChallenge);
    let challenge = first.challenge.unwrap();
    let lookup = RegistrationRequest {
        registration: first.registration,
    };
    team.settle().await;
    refused(b.call::<ops::WebhookGet>(&lookup).await, Outcome::NotFound);
    refused(
        b.call::<ops::WebhookVerify>(&lookup).await,
        Outcome::NotFound,
    );
    refused(
        a.call::<ops::WebhookRegister>(&request).await,
        Outcome::CasConflict,
    );
    let listed = completed(a.call::<ops::WebhookList>(&page(team.space)).await);
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].challenge.as_ref(), Some(&challenge));
    assert!(sink.deliveries().is_empty());
    refused(
        a.call::<ops::WebhookVerify>(&lookup).await,
        Outcome::SignatureInvalid,
    );
    let probe = sink.wait_for(1, WAIT).await;
    let path = format!("/.well-known/ratatoskr-sink/{}", first.registration);
    assert_eq!(probe[0].path, path);
    assert_eq!(probe[0].method, "GET");
    assert!(probe[0].body.is_empty());
    assert_eq!(
        challenge.url,
        format!("{}{path}", sink.url().trim_end_matches("/hook"))
    );
    sink.install_challenge(path, challenge.token);
    let verified = completed(a.call::<ops::WebhookVerify>(&lookup).await);
    assert_eq!(verified.state, WebhookState::Verified);
    assert!(verified.challenge.is_none());
    assert_eq!(
        completed(a.call::<ops::WebhookGet>(&lookup).await),
        verified
    );
    a.close().await;
    close_broker_client(team.a).await;
    let id = team
        .bob
        .endpoint
        .send_text(team.space, team.thread, "offline delivery".into())
        .await
        .unwrap();
    let expected = team.b.wait_accepted(id, WAIT).await.unwrap();

    let mut count = 2;
    let mut replay = rtk_webhooks::http_signatures::ReplayCache::new(100).unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            let requests = sink.wait_for(count, WAIT).await;
            let delivered = &requests[count - 1];

            assert_eq!(delivered.method, "POST");
            assert_eq!(delivered.path, "/hook");
            let batch: rtk_proto::FrameBatch = rtk_codec::from_slice(&delivered.body).unwrap();
            let encoded = data_encoding::BASE64
                .decode(delivered.headers["ratatoskr-request-proof"].as_bytes())
                .unwrap();
            let proof: rtk_proto::Signed<DeliveryProof> = rtk_codec::from_slice(&encoded).unwrap();
            let binding = SessionBinding {
                principal: team.alice.principal,
                device: team.alice.device,
                session: batch.session,
                broker_key: team.pki.broker.verifying_key(),
                expires: team.pki.now().saturating_add(DurationMs::from_secs(30)),
            };
            verify_request(
                &proof,
                &binding,
                "POST",
                "/hook",
                &delivered.body,
                team.pki.now(),
                &mut replay,
            )
            .unwrap();
            for frame in batch.frames {
                if frame.is::<rtk_broker::wire::NoticeDeliver>() {
                    let notice=frame.open::<rtk_broker::wire::NoticeDeliver>().unwrap();
                    assert_eq!(notice.annotation.verify(&binding.broker_key).unwrap().space,team.space);
                    team.alice.endpoint.apply_initial_broker_notice(notice).await.unwrap();
                    continue;
                }
                let message: rtk_proto::Deliver = frame.open().unwrap();
                let annotation = message.annotation.verify(&binding.broker_key).unwrap();
                team.alice.endpoint.process_delivery(message.clone()).await.unwrap();
                assert_eq!(annotation.space, team.space);
                if annotation.seq == expected {
                    assert_eq!(message.header.statement.sender_device, team.bob.device);
                    assert_eq!(annotation.header_digest, message.header.digest().unwrap());
                    let received=team.alice.endpoint.visible_message(annotation.message_ref()).await.unwrap();
                    assert_eq!(received.author,team.bob.principal);
                    assert!(matches!(received.payload,Payload::Text(body) if body.text=="offline delivery"));
                    return;
                }
            }
            count += 1;
        }
    })
    .await
    .unwrap();
    b.close().await;
    close_broker_client(team.b).await;
    if let ServiceBroker::Native { broker, .. } = team._broker {
        broker.shutdown().await;
    }
}

fn policy_for_report(team: &Team, payload: &rtk_proto::SecretPayload) -> Vec<u8> {
    use rtk_secrets::{
        budget::{BudgetMode, BudgetPolicy, Rate},
        custody::CapabilityEvidence,
        ledger::Charge,
        policy::{
            Acknowledgments, ContainedForm, Destination, Recipient, Reveal, UseClause, UseForm,
            UsePolicy,
        },
    };
    use rtk_types::*;
    let principal = team.alice.principal;
    let handle = payload.handle.id();
    let expires = team.pki.now().saturating_add(DurationMs::from_hours(1));
    let policy = UsePolicy {
        handle,
        lineage: LineageId::from_bytes([64; 16]),
        creator: principal,
        generation: Generation(1),
        evidence: CapabilityEvidence {
            kind: SecretKind::Token,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        },
        recipients: vec![Recipient {
            device: None,
            principal,
            agent: false,
            custodian: payload.envelopes[0].custodian_key.into(),
        }],
        uses: vec![UseClause {
            name: "http-header".into(),
            form: UseForm::Contained {
                form: ContainedForm::HttpHeader,
                position: "authorization".into(),
                method: Some("GET".into()),
                path_prefix: Some("/resource".into()),
            },
            destination: Destination::Origin {
                origin: "https://example.org".into(),
                identity_pin: [3; 32],
            },
            class: UseClass::Mediated(MraClass::Mra4),
            parameters: Default::default(),
            effect: EffectClass::E1,
            charged: false,
            response_alphabet: Charge::bits(1).unwrap(),
            rate: Some(Rate {
                count: 1,
                per: DurationMs::from_mins(1),
            }),
            twin: None,
        }],
        relay: None,
        depth: 0,
        budget: BudgetPolicy {
            carry: None,
            grown: None,
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
        },
        expires,
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: None,
        carry_key: None,
        leak_holders: None,
        revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
    };
    rtk_custodian::PolicyBundle {
        pair: None,
        policy,
        root: None,
        relays: vec![],
        token: vec![42; 16],
        grant: None,
        activation: None,
        grants: vec![],
    }
    .encode()
    .unwrap()
}

/// §21.1 keeps the version at each delegation even after further edits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_explanation_keeps_per_hop_versions_and_lower_settlement() {
    let team = Team::new().await;
    let ServiceBroker::Memory { _broker: broker } = &team._broker else {
        unreachable!()
    };
    let endpoint = &team.alice.endpoint;
    let space = team.space;
    let mut requests = Vec::new();
    for version in 0..3 {
        let change = endpoint
            .write_role(
                space,
                rtk_sdk::RoleWrite {
                    role: "reviewers".into(),
                    expected: Generation(version),
                    rights: [Right::new("send").unwrap()].into(),
                    holders: [team.alice.principal].into(),
                    constraints: Default::default(),
                    parents: Vec::new(),
                    expires: None,
                    reason: format!("review round {version}"),
                    stop: Default::default(),
                },
                if version == 0 {
                    rtk_sdk::RoleMutation::Create
                } else {
                    rtk_sdk::RoleMutation::Edit
                },
            )
            .await
            .unwrap();
        team.a.wait_accepted(change, WAIT).await.unwrap();
        eventually(endpoint, || async {
            endpoint
                .role_record(space, "reviewers".into())
                .await
                .is_ok_and(|role| role.version == Generation(version + 1))
        })
        .await;
        let capability = endpoint
            .request_capability(space, "send".into(), DurationMs::from_hours(2))
            .await
            .unwrap();
        let (id, request) = endpoint
            .request_with_budget(
                rtk_sdk::RequestSpec {
                    space,
                    thread: team.thread,
                    op: "send".into(),
                    args: Vec::new(),
                    capability,
                    deadline: team.pki.now().saturating_add(DurationMs::from_hours(1)),
                    parent: requests.last().copied(),
                    audience: Audience::ThreadSubscribers,
                    wake: WakeLevel::None,
                    wake_targets: Default::default(),
                },
                (version == 2).then(|| rtk_proto::BudgetClaim {
                    ledger: "tokens".into(),
                    amount: 17,
                }),
            )
            .await
            .unwrap();
        team.a.wait_accepted(id, WAIT).await.unwrap();
        requests.push(request);
    }
    let request = requests[2];
    let header = broker
        .log(space)
        .await
        .into_iter()
        .find(|entry| entry.header.statement.request_id == request)
        .unwrap()
        .header
        .statement;
    let reservation = broker.signs(rtk_sdk::BudgetReservation {
        space,
        request,
        ledger: "tokens".into(),
        maximum: 17,
        commitment: header.content_commitment,
        policy_generation: endpoint.space_info(space).await.unwrap().policy_generation,
        reserved_at: team.pki.now(),
        expires: team.pki.now().saturating_add(DurationMs::from_hours(1)),
    });
    for member in [&team.alice, &team.bob] {
        member
            .endpoint
            .record_budget_reservation(reservation.clone())
            .await
            .unwrap();
    }
    let seq = broker
        .sequence_notice(
            space,
            rtk_broker::wire::Notice::BudgetSettled {
                request,
                ledger: "tokens".into(),
                settlement: rtk_broker::budget::Settlement::Usage { actual: 7 },
            },
            None,
        )
        .await;
    eventually(endpoint, || async {
        endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let (a, b) = team.sockets().await;
    let trace = completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Request(request),
            diagram: false,
        })
        .await,
    );
    assert_eq!(
        trace.budgets,
        vec![BudgetTrace {
            request,
            assurance: "space slice only. Uncontrolled spend is advisory, no bound".into(),
            credentials: "not established by a sequencer claim".into(),
            disputed: None,
            reserved: 17,
            settled: Some(7),
            unit: "tokens".into()
        }]
    );
    assert_eq!(trace.role_version, Some(Generation(3)));
    assert_eq!(trace.delegations.len(), 2);
    for (index, hop) in trace.delegations.iter().enumerate() {
        assert_eq!(hop.request, requests[index]);
        assert_eq!(hop.principal, team.alice.principal);
        assert_eq!(hop.generation, Generation(1));
        assert_eq!(hop.role_version, Some(Generation(index as u64 + 1)));
    }
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disclosure_explanation_requires_more_than_a_routed_header() {
    use rtk_crypto::KeyStore;
    let team = Team::new().await;
    let mut compose = Compose::new(
        team.space,
        team.thread,
        Payload::Text(TextPayload {
            text: "addressed only to the sender".into(),
            supersedes: None,
        }),
    );
    compose.audience = Audience::Principals([team.alice.principal].into());
    let id = team.alice.endpoint.send(compose).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    let message = team.alice.endpoint.sent_ref(id).await.unwrap();
    assert_eq!(
        team.bob
            .endpoint
            .message_trace(message)
            .await
            .unwrap()
            .entry
            .status,
        rtk_sdk::HistoryStatus::NotAddressed
    );
    let ledger_id = rtk_proto::LedgerId::from_bytes([76; 16]);
    let signed = rtk_proto::Signed::sign(
        rtk_proto::DisclosureIntent {
            webhook: None,
            ledger_id,
            attempt_id: rtk_types::AttemptId::from_bytes([77; 16]),
            space: team.space,
            object: rtk_proto::DisclosedObject::Message(message),
            path: rtk_proto::DisclosurePath::Projection,
            recipient_class: rtk_proto::RecipientClass::NamedSink,
            host_operated: false,
            actor: team.alice.device,
            time: team.pki.now(),
            expiry: None,
        },
        &team
            .alice
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let id = team
        .alice
        .endpoint
        .send(Compose::new(
            team.space,
            team.thread,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.disclosure".into(),
                body: rtk_codec::to_vec(&signed).unwrap(),
            }),
        ))
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    team.settle().await;
    let control = team.alice.endpoint.sent_ref(id).await.unwrap();
    assert!(team.bob.endpoint.refusal(control).await.unwrap().is_none());
    let (a, b) = team.sockets().await;
    let input = ExplainRequest {
        target: ExplainTarget::Disclosure(ledger_id.into()),
        diagram: true,
    };
    assert!(
        completed(a.call::<ops::Explain>(&input).await)
            .mermaid
            .is_some()
    );
    refused(b.call::<ops::Explain>(&input).await, Outcome::NotFound);
    assert!(
        team.bob
            .endpoint
            .disclosures(team.space, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    team.alice.endpoint.burn_local(message).await.unwrap();
    assert!(
        completed(a.call::<ops::Explain>(&input).await)
            .detail
            .is_some()
    );
    a.close().await;
    b.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}

/// Local API, §6.15. The directory supplies documents. Only the pinned keys
/// can vouch for them, including when a document changes after preview.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_organization_templates_are_shown_previewed_and_rechecked() {
    use rtk_policy::{TemplateDocument, TemplatePublisher};
    let mut pki = common::system_pki();
    let peer = pki.peer_org(89);
    let team = Team::with_pki(pki).await;
    let socket = Socket::start(team.alice.endpoint.clone(), team.a.clone(), &team.pki).await;
    let path = socket._directory.path().join("templates.rce");
    let install = |documents: &[TemplateDocument]| {
        std::fs::write(&path, rtk_codec::to_vec(documents).unwrap()).unwrap();
    };
    let mut document = TemplateDocument::builtin(SpaceTemplate::Team);
    document.publisher = TemplatePublisher::Org(team.pki.org);
    document.custom_id = Some("template.workgroup".into());
    document.policy.webhooks_allowed = false;
    let document = document.sign(&team.pki.root).unwrap();
    install(std::slice::from_ref(&document));
    let template = TemplateRequest {
        template: "template.workgroup".parse().unwrap(),
    };
    let view = completed(socket.call::<ops::TemplateGet>(&template).await);
    assert!(view.description.contains(&team.pki.org.to_string()));
    assert_eq!(view.document.decode().unwrap(), document);
    let listed = completed(
        socket
            .call::<ops::TemplateList>(&PageRequest {
                space: None,
                cursor: None,
                limit: 20,
            })
            .await,
    );
    assert!(listed.items.contains(&view));
    let create: SpaceCreateRequest = serde_json::from_value(serde_json::json!({
        "name": "Working group", "template": "template.workgroup",
        "confidentiality": "sealed", "discoverability": "private",
        "required_capabilities": [], "history_policy": "none"
    }))
    .unwrap();
    let preview = completed(
        socket
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::Template(TemplateApplyRequest { create }),
                cached_only: true,
            })
            .await,
    );
    assert!(!preview.template_policy.unwrap().webhooks_allowed);
    let apply = TemplateApplyRequest {
        create: preview.space_creation.unwrap(),
    };
    let mut changed = document.clone();
    changed.policy.webhooks_allowed = true;
    install(&[changed]);
    refused(
        socket.call::<ops::TemplateApply>(&apply).await,
        Outcome::SignatureInvalid,
    );
    install(&[document.clone(), document.clone()]);
    refused(
        socket.call::<ops::TemplateGet>(&template).await,
        Outcome::Malformed,
    );
    install(&[document]);
    let created = completed(socket.call::<ops::TemplateApply>(&apply).await);
    assert_eq!(created.label, preview.label);
    assert!(!created.template_policy.unwrap().webhooks_allowed);
    let read = completed(
        socket
            .call::<ops::SpaceGet>(&SpaceRequest {
                space: created.space,
            })
            .await,
    );
    assert!(!read.template_policy.unwrap().webhooks_allowed);
    // A known publisher can be inspected before it can be applied. The publisher
    // cannot grant the user that right. Only the user's own organization can.
    let mut foreign = TemplateDocument::builtin(SpaceTemplate::Team);
    foreign.custom_id = Some(template.template.to_string());
    foreign.publisher = TemplatePublisher::Org(peer.org);
    let mut foreign = foreign.sign(&peer.root).unwrap();
    install(std::slice::from_ref(&foreign));
    let view = completed(socket.call::<ops::TemplateGet>(&template).await);
    assert!(view.description.contains(&peer.org.to_string()));
    refused(
        socket.call::<ops::TemplateApply>(&apply).await,
        Outcome::PolicyDenied,
    );
    let grant = rtk_policy::ScopedGrant::new(
        &common::operations(),
        team.alice.principal,
        Right::new("template:apply").unwrap(),
        rtk_policy::GrantTarget::TemplatePublisher {
            issuer: team.pki.org,
            publisher: peer.org,
        },
        team.pki.now(),
        team.pki.now().saturating_add(DurationMs::from_mins(5)),
        Generation(0),
    )
    .unwrap();
    foreign.apply_grant = Some(rtk_proto::Signed::sign(grant, &team.pki.root).unwrap());
    install(&[foreign]);
    let mut partner = apply;
    partner.create.policy = None;
    partner.create.name = "Partner group".into();
    let from_partner = completed(socket.call::<ops::TemplateApply>(&partner).await);
    assert!(from_partner.template_policy.unwrap().webhooks_allowed);
    // §18.6: after the organization's root rotated, a template under the earlier one no longer
    // stands. It leaves the list without hiding what still does.
    let mut under = TemplateDocument::builtin(SpaceTemplate::Team);
    under.publisher = TemplatePublisher::Org(team.pki.org);
    under.custom_id = Some("template.earlier-root".into());
    let earlier = under.clone().sign(&team.pki.root).unwrap();
    let new_root =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::OrgRoot);
    under.custom_id = Some("template.present-root".into());
    let present = under.sign(&new_root).unwrap();
    install(&[earlier, present]);
    let names = async || {
        let request = PageRequest {
            space: None,
            cursor: None,
            limit: 20,
        };
        completed(socket.call::<ops::TemplateList>(&request).await)
            .items
            .into_iter()
            .map(|template| template.id.to_string())
            .filter(|id| id.ends_with("-root"))
            .collect::<Vec<_>>()
    };
    assert_eq!(names().await, ["template.earlier-root"]);
    let now = team.pki.now();
    let certificate = rtk_identity::IdentityAuthorityKeyCertificate::sign(
        team.pki.org,
        team.pki.authority.verifying_key(),
        team.pki.authority_cert.issued_at,
        now.saturating_add(DurationMs::from_days(30)),
        &new_root,
    )
    .unwrap();
    let mut rotation = rtk_identity::SignedOrgRootRotation::sign(
        rtk_identity::OrgRootRotation {
            org: team.pki.org,
            old_root: team.pki.root.verifying_key(),
            new_root: new_root.verifying_key(),
            generation: 1,
            issued_at: now,
            agreed_by: team.pki.signers(),
            signers: team.pki.signers(),
            authorities: vec![certificate],
        },
        &team.pki.root,
        &new_root,
    )
    .unwrap();
    rotation.add_signer(&team.pki.authority).unwrap();
    let statement = rtk_sdk::OrgRootStatement::Rotation { rotation };
    assert!(team.alice.endpoint.relay_org_root(statement).await.unwrap());
    assert_eq!(names().await, ["template.present-root"]);
    socket.close().await;
    close_broker_client(team.a).await;
    close_broker_client(team.b).await;
}
