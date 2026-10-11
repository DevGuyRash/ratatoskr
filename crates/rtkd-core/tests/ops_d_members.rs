#![cfg(unix)]
//! Member-sensitive service operations exercised through the public Unix-socket API.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;

use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_api::{Operation, Request, dto::*, ops};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{Audience, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{AuthorityRules, BrokerClient, Compose, Endpoint, SpaceKind};
use rtk_types::{DurationMs, Generation, Outcome, RequestId, SpaceId, ThreadId, WakeLevel};
use rtkd_core::api::{ApiCaller, ApiExecutor, LocalApi};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct Executor {
    endpoint: Endpoint,
    broker: Arc<BrokerClient>,
    blobs: Arc<common::blobs::Blobs>,
    changes: watch::Sender<u64>,
}

impl ApiExecutor for Executor {
    async fn execute(
        &self,
        _: ApiCaller,
        request: Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        let operation = request.operation();
        match request {
            request @ (Request::NoticePost(_)
            | Request::NoticeList(_)
            | Request::ReputationInspect(_)
            | Request::ReputationRespond(_)) => {
                rtkd_core::ops::notification::dispatch_endpoint(
                    operation,
                    request,
                    &self.endpoint,
                    &self.changes,
                )
                .await
            }
            Request::MessageCrossPost(input) => {
                rtkd_core::ops::message::cross_post_endpoint(
                    operation,
                    input,
                    &self.endpoint,
                    self.broker.clone(),
                    &self.changes,
                )
                .await
            }
            Request::ProgressSend(input) => {
                rtkd_core::ops::message::progress_send(input, &self.endpoint, &self.changes).await
            }
            Request::AttachmentRead(input) => {
                rtkd_core::ops::message::attachment_read(input, &self.endpoint, self.blobs.as_ref())
                    .await
            }
            Request::Report(input) => {
                rtkd_core::ops::message::report_endpoint(
                    input,
                    &self.endpoint,
                    self.broker.clone(),
                    &self.changes,
                )
                .await
            }
            Request::Explain(input) => {
                rtkd_core::ops::diagnostics::explain_endpoint(operation, input, &self.endpoint)
                    .await
            }
            Request::Preflight(input) => {
                rtkd_core::ops::diagnostics::preflight_endpoint(operation, input, &self.endpoint)
                    .await
            }
            Request::MessageRead(input) => rtkd_core::api::completed(
                operation,
                rtkd_core::ops::message::read_endpoint(&self.endpoint, input.message).await?,
            ),
            Request::MessageSend(input) => {
                let info = self
                    .endpoint
                    .space_info(input.space)
                    .await
                    .map_err(rtkd_core::ops::domain)?;
                let compose = Compose::new(
                    input.space,
                    input.thread.unwrap_or(info.main_thread),
                    Payload::Text(TextPayload {
                        text: input.text,
                        supersedes: None,
                    }),
                );
                self.endpoint
                    .send(compose)
                    .await
                    .map_err(rtkd_core::ops::domain)?;
                rtkd_core::api::reported(operation, Outcome::DurablyQueued, None, None)
            }
            _ => Err(rtkd_core::ops::domain(Outcome::Malformed)),
        }
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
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
        )
        .await
        .unwrap();
    let id = team
        .alice
        .endpoint
        .declare_reporting(rtk_sdk::ReportingPolicy {
            space: team.space,
            recipient,
            enabled: true,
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
    let (reason, packets): (String, Vec<rtk_sdk::EncryptedReport>) =
        rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(reason, request.reason);
    assert_eq!(packets.len(), 1);
    let report = team
        .bob
        .endpoint
        .open_report(packets[0].clone())
        .await
        .unwrap();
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
    assert_eq!(
        team.alice
            .endpoint
            .disclosures(team.space, None, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    team.alice.endpoint.burn_local(source).await.unwrap();
    refused(
        a.call::<ops::Report>(&request).await,
        Outcome::BurnedBeforeDelivery,
    );
    a.close().await;
    b.close().await;
    Arc::try_unwrap(team.a).ok().unwrap().close().await;
    Arc::try_unwrap(team.b).ok().unwrap().close().await;
}

struct Socket {
    client: rtk_api::LocalClient,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<rtkd_core::Result<()>>,
    _directory: tempfile::TempDir,
}

impl Socket {
    async fn start(
        endpoint: Endpoint,
        broker: Arc<BrokerClient>,
        blobs: Arc<common::blobs::Blobs>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("api.sock");
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let (changes, _) = watch::channel(0);
        let executor = Arc::new(Executor {
            endpoint,
            broker,
            blobs,
            changes,
        });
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

    async fn close(self) {
        self.cancel.cancel();
        self.task.await.unwrap().unwrap();
    }
}

struct Team {
    pki: Pki,
    _broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: Arc<BrokerClient>,
    b: Arc<BrokerClient>,
    space: SpaceId,
    thread: ThreadId,
    blobs: Arc<common::blobs::Blobs>,
}

impl Team {
    async fn new() -> Self {
        let pki = common::system_pki();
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
        let blobs = Arc::new(common::blobs::Blobs::start(&pki).await);
        Self {
            pki,
            _broker: broker,
            alice,
            bob,
            a,
            b,
            space,
            thread,
            blobs,
        }
    }

    async fn sockets(&self) -> (Socket, Socket) {
        (
            Socket::start(
                self.alice.endpoint.clone(),
                self.a.clone(),
                self.blobs.clone(),
            )
            .await,
            Socket::start(
                self.bob.endpoint.clone(),
                self.b.clone(),
                self.blobs.clone(),
            )
            .await,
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

fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        reply => panic!("expected completed: {reply:?}"),
    }
}

fn refused<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    assert!(
        matches!(response.reply, Reply::Reported { outcome, result: None, proposal_id: None, .. } if outcome == expected),
        "expected {expected}"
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
        quote: None,
        mentions: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notice_replacement_is_active_and_another_author_cannot_replace_it() {
    let team = Team::new().await;
    let (a, b) = team.sockets().await;
    let initial = NoticeRequest {
        space: team.space,
        notice: rtk_proto::NoticePayload {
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
                break notice.message;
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
    Arc::try_unwrap(team.a).ok().unwrap().close().await;
    Arc::try_unwrap(team.b).ok().unwrap().close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reputation_inputs_keep_signed_responses_and_burned_evidence_remains_an_attestation() {
    let team = Team::new().await;
    let id = team
        .alice
        .endpoint
        .send_text(team.space, team.thread, "observed evidence".into())
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let evidence = team.alice.endpoint.sent_ref(id).await.unwrap();
    team.settle().await;
    team.bob
        .endpoint
        .observe_reputation(team.alice.principal, evidence, DurationMs::from_hours(1))
        .await
        .unwrap();
    let inputs = team
        .bob
        .endpoint
        .reputation_inputs(team.alice.principal, None, 128)
        .await
        .unwrap();
    team.alice
        .endpoint
        .inspect_reputation_input(inputs[0].clone())
        .await
        .unwrap();
    let (a, b) = team.sockets().await;
    assert_eq!(
        completed(b.call::<ops::ReputationInspect>(&page(team.space)).await)
            .items
            .len(),
        1,
        "the observer can inspect an input about another member"
    );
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
    assert_eq!(after.items[0].response, Some(reference));
    a.close().await;
    b.close().await;
    Arc::try_unwrap(team.a).ok().unwrap().close().await;
    Arc::try_unwrap(team.b).ok().unwrap().close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progress_renews_only_the_current_claim_holders_request() {
    let team = Team::new().await;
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
    let (a, b) = team.sockets().await;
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
    Arc::try_unwrap(team.a).ok().unwrap().close().await;
    Arc::try_unwrap(team.b).ok().unwrap().close().await;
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
            team.blobs.as_ref(),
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
    assert!(!team.blobs.has_plaintext(b"attachment privacy canary"));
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
    Arc::try_unwrap(team.a).ok().unwrap().close().await;
    Arc::try_unwrap(team.b).ok().unwrap().close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preflight_is_read_only_and_unknown_consent_and_read_rights_are_preserved() {
    let team = Team::new().await;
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
    let preview = completed(
        b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not submitted")),
            cached_only: true,
        })
        .await,
    );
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
    let explanation = completed(
        b.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Wake(message),
            diagram: true,
        })
        .await,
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
    refused(
        b.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send(team.space, "not authorized")),
            cached_only: true,
        })
        .await,
        Outcome::PolicyDenied,
    );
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
    refused(
        b.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Message(message),
            diagram: false,
        })
        .await,
        Outcome::NotVisible,
    );
    a.close().await;
    b.close().await;
    Arc::try_unwrap(team.a).ok().unwrap().close().await;
    Arc::try_unwrap(team.b).ok().unwrap().close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_post_needs_a_scoped_export_grant_and_a_bound_human_approval() {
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
            common::release::trust(),
            common::release::update(3, team.pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let rendered = team.alice.endpoint.proposal(proposal).await.unwrap();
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
            common::release::trust(),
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
    a.close().await;
    b.close().await;
    Arc::try_unwrap(team.a).ok().unwrap().close().await;
    Arc::try_unwrap(team.b).ok().unwrap().close().await;
}
