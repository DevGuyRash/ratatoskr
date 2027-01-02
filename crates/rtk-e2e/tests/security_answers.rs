//! PRD §20: "each answer below is available as a typed result through the CLI and the local
//! API." Every question is asked of one shipped daemon through both, about things made through
//! the same two surfaces. The effect whose process was killed is in `extensions.rs`.
#![cfg(target_os = "linux")]
mod support;

use rtk_api::{dto::*, ops};
use rtk_labels::ux::*;
use rtk_labels::{QuestionId, SecurityAnswer, TypedAnswer};
use rtk_types::{DurationMs, Outcome, RequestId, SpaceId, WakeLevel};
use support::{Daemon, completed};

struct Asked {
    daemon: Daemon,
    seen: Vec<QuestionId>,
}
impl Asked {
    /// Ask through the CLI and the local API; both must give the same typed answer.
    async fn ask(&mut self, arguments: &[&str], question: SecurityQuestion) -> SecurityAnswer {
        let (status, reply) = self.daemon.cli(arguments, None).await;
        assert!(status.success(), "{arguments:?}: {reply}");
        let by_cli: SecurityAnswer =
            completed(serde_json::from_value(reply).expect("a typed answer"));
        let by_api = completed(self.daemon.call::<ops::SecurityAnswer>(&question).await);
        match (by_cli.answer(), by_api.answer()) {
            // The facts age between the two questions. What was seen, and when, stays.
            (TypedAnswer::Guarantee(cli), TypedAnswer::Guarantee(api)) => {
                let facts = |answer: &rtk_labels::ux::GuaranteeAnswer| {
                    let mut lines = answer.guarantees.clone();
                    for basis in lines.iter_mut().flat_map(|line| line.bases.values_mut()) {
                        basis.age = None;
                    }
                    lines
                };
                assert_eq!(facts(cli), facts(api), "{arguments:?}");
            }
            _ => assert_eq!(by_cli, by_api, "{arguments:?}"),
        }
        assert!(!by_api.text().is_empty());
        self.seen.push(by_api.question());
        by_api
    }
}

/// Send `text`, and wait until it is in the space.
async fn send(daemon: &Daemon, space: SpaceId, key: u8, text: &str) -> rtk_types::MessageRef {
    let queued = daemon
        .call::<ops::MessageSend>(&MessageSendRequest {
            space,
            thread: None,
            text: text.into(),
            idempotency_key: RequestId::from_bytes([key; 16]),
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
            // Its author lets a snapshot of it leave the space (PRD §8.8).
            derivative_policy: Some(rtk_proto::DerivativePolicy {
                snapshot: rtk_proto::DerivativeValue::Allow,
                ..Default::default()
            }),
        })
        .await;
    assert!(
        matches!(
            queued.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: rtk_types::Outcome::DurablyQueued,
                    ..
                }
        ),
        "{queued:?}"
    );
    let search = SearchRequest {
        space: Some(space),
        query: text.into(),
        page: PageRequest {
            space: Some(space),
            ..Default::default()
        },
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let found = completed(daemon.call::<ops::MessageSearch>(&search).await);
            if let Some(sent) = found
                .items
                .iter()
                .find(|item| item.text.as_deref() == Some(text))
            {
                return sent.message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the message is in the space")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_security_question_has_a_typed_answer_from_the_cli_and_the_local_api() {
    let daemon = Daemon::start().await;
    let (status, reply) = daemon.cli(&["up"], None).await;
    assert!(status.success(), "{reply}");
    let up: UpResult = completed(serde_json::from_value(reply).unwrap());
    let space = up.solo.space;
    let space_id = space.to_string();
    let kept = send(&daemon, space, 1, "stays here").await;
    let shared = send(&daemon, space, 2, "leaves by a link").await;
    let second = send(&daemon, space, 3, "another selected message").await;
    // PRD §12.9: nothing leaves a space before its author's decision about that is published there.
    completed(
        daemon
            .call::<ops::DerivativeConsentPublish>(&DerivativeConsentRequest {
                space,
                value: rtk_proto::DerivativeValue::Allow,
            })
            .await,
    );
    let mut creation = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: None,
        shortener: None,
        space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_policy::LinkVerb::View,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![shared, second],
        expiry: Some(
            rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_hours(2)),
        ),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: None,
        enroll: None,
    };
    let link = completed(daemon.call::<ops::LinkCreate>(&creation).await).link;
    // An inbound box in the same room exports none of its messages.
    creation.messages.clear();
    creation.verb = rtk_policy::LinkVerb::Post;
    creation.uses = Some(3);
    let inbound = completed(daemon.call::<ops::LinkCreate>(&creation).await).link;
    let devices = completed(
        daemon
            .call::<ops::DeviceList>(&PrincipalPageRequest {
                principal: up.principal,
                cursor: None,
                limit: 16,
            })
            .await,
    );
    let device = devices.items[0]
        .certificate
        .decode()
        .unwrap()
        .statement
        .device;
    let mut asked = Asked {
        daemon,
        seen: Vec::new(),
    };

    let origin = asked
        .ask(
            &["security", "device-origin", &device.to_string()],
            SecurityQuestion::DeviceOrigin { device },
        )
        .await;
    assert_eq!(origin.text(), "new principal");

    let growth = asked
        .ask(
            &["security", "growth", &space_id],
            SecurityQuestion::Growth { space },
        )
        .await;
    assert!(matches!(
        growth.answer(),
        TypedAnswer::PreSend(answer) if answer.changes.is_empty() && !answer.paused
    ));

    let readers = asked
        .ask(
            &["security", "readers", &space_id],
            SecurityQuestion::Readers { space },
        )
        .await;
    let TypedAnswer::Confidentiality(answer) = readers.answer() else {
        panic!("expected the space inventories");
    };
    assert_eq!(answer.roster.len(), 1);
    assert_eq!(answer.roster[0].device, device);
    for disclosure in [
        "couriers see file presence",
        "sequencer sees the ordered references",
        "link files to senders, threads, audiences",
        "readable backups can learn the associations",
        "transfer operators see ciphertext references",
        "proxies that terminate a transfer",
        "A download does not establish a read",
    ] {
        assert!(answer.file_visibility.contains(disclosure));
        assert!(readers.text().contains(disclosure));
    }

    assert!(
        readers
            .text()
            .contains("Hosted models process the plaintext")
    );
    assert!(readers.text().contains("Sequencer equivocation (verified)"));
    let conversation = asked
        .ask(
            &["security", "two-person", &space_id],
            SecurityQuestion::TwoPerson { space },
        )
        .await;
    assert_eq!(conversation.text(), "locked to you alone");

    let visibility = asked
        .ask(
            &["security", "visibility", &space_id],
            SecurityQuestion::Visibility { space: Some(space) },
        )
        .await;
    assert!(matches!(
        visibility.answer(),
        TypedAnswer::Visibility(Visibility::Private)
    ));

    // Nobody asked to be listed and no handle was issued.
    let mine = asked
        .ask(
            &["security", "visibility"],
            SecurityQuestion::Visibility { space: None },
        )
        .await;
    assert!(matches!(
        mine.answer(),
        TypedAnswer::Visibility(Visibility::PrincipalPrivate)
    ));

    // The ledger tells the message that left from the one that did not.
    let left = serde_json::to_string(&shared).unwrap();
    let disclosed = asked
        .ask(
            &["security", "disclosures", &left],
            SecurityQuestion::Disclosures { message: shared },
        )
        .await;
    let TypedAnswer::Disclosure(ledger) = disclosed.answer() else {
        panic!("UX-6")
    };
    assert!(disclosed.text().contains("§19 storage: unqualified"));
    assert_eq!(ledger.declared.len(), 1, "{ledger:?}");
    assert_eq!(ledger.declared[0].path, "link L1");
    assert_eq!(
        ledger.declared[0].object,
        format!("message {}", shared.seq.0)
    );
    assert!(!disclosed.text().contains("source selection is unavailable"));
    assert!(disclosed.text().contains("Link holders who acquired"));
    assert!(disclosed.text().contains("encryption layer unknown"));
    assert!(
        disclosed
            .text()
            .contains("backup retention after deletion: unknown")
    );
    for (message, linked) in [(kept, false), (shared, true), (second, true)] {
        let id = serde_json::to_string(&message).unwrap();
        let (status, reply) = asked.daemon.cli(&["explain", "message", &id], None).await;
        assert!(status.success(), "{reply}");
        let limits =
            reply["reply"]["result"]["detail"]["message"]["disclosures"]["limits"].to_string();
        assert!(
            limits.contains("screenshots") && limits.contains("Broker backups"),
            "{limits}"
        );
        assert_eq!(
            limits.contains("Link holders who acquired"),
            linked,
            "{limits}"
        );
        for absent in [
            "Webhook sinks",
            "A secret value",
            "Quoted excerpts",
            "Content mirrored",
        ] {
            assert!(!limits.contains(absent), "{limits}");
        }
    }
    let quiet = completed(
        asked
            .daemon
            .call::<ops::SecurityAnswer>(&SecurityQuestion::Disclosures { message: kept })
            .await,
    );
    assert!(matches!(
        quiet.answer(),
        TypedAnswer::Disclosure(ledger) if ledger.declared.is_empty()
    ));

    let panel = asked
        .ask(
            &["security", "link", &link.to_string()],
            SecurityQuestion::Link { link },
        )
        .await;
    let TypedAnswer::Link(answer) = panel.answer() else {
        panic!("UX-7")
    };
    assert_eq!((answer.level.as_str(), answer.live), ("L1", Some(true)));
    assert!(!answer.host_proof_paths.is_empty());

    // The reference manifest (Appendix F3) says nothing about waking or requests, which the defaults
    // decide. So somebody's requests are refused by a rule first.
    let consent = asked
        .daemon
        .call::<ops::ConsentList>(&ConsentRequest::default())
        .await;
    let base_version = completed(consent).version;
    let refused = ConsentNarrowChange::AddDeny {
        subject: rtk_proto::ConsentSubject::Principal(rtk_types::PrincipalId::from_bytes([7; 16])),
        action: rtk_proto::ConsentAction::Dispatch,
        scope: rtk_proto::ConsentScope::Global,
        bridge: None,
    };
    let narrow = ConsentNarrowRequest {
        base_version,
        changes: vec![refused],
    };
    let narrowed = asked.daemon.call::<ops::ConsentNarrow>(&narrow).await;
    assert!(
        matches!(
            narrowed.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
        ),
        "{narrowed:?}"
    );
    let consent = asked
        .ask(&["security", "consent"], SecurityQuestion::Consent {})
        .await;
    let TypedAnswer::Consent(before) = consent.answer() else {
        panic!("UX-9")
    };
    assert!(before.rules.iter().all(|rule| !rule.disclosed_to_host));
    assert!(!consent.text().contains("disclosed to host"));
    // Once a rule was given to the broker, the panel says that the host knows it.
    let told = before
        .rules
        .iter()
        .find(|rule| rule.what == "requests to me")
        .expect("the panel lists the refusal, which a broker can enforce")
        .rule;
    let filter = format!(r#"{{"rules":[{told}],"rate_limit":null}}"#);
    let (status, reply) = asked
        .daemon
        .cli(&["consent", "broker-filter", "--args", &filter], None)
        .await;
    assert!(status.success(), "{reply}");
    let consent = asked
        .ask(&["security", "consent"], SecurityQuestion::Consent {})
        .await;
    let TypedAnswer::Consent(after) = consent.answer() else {
        panic!("UX-9")
    };
    let marked: Vec<_> = after
        .rules
        .iter()
        .filter(|rule| rule.disclosed_to_host)
        .map(|rule| rule.rule)
        .collect();
    assert_eq!(marked, [told]);
    assert_eq!(consent.text().matches("disclosed to host").count(), 1);

    // A daemon on one machine cannot show that its agent is kept from the controller key.
    let loosening = asked
        .ask(
            &["security", "consent-loosening"],
            SecurityQuestion::ConsentLoosening {},
        )
        .await;
    assert!(matches!(
        loosening.answer(),
        TypedAnswer::ConsentSelfLoosening { possible, .. } if *possible != Some(false)
    ));

    let controller = asked
        .ask(&["security", "controller"], SecurityQuestion::Controller {})
        .await;
    let TypedAnswer::Controller(answer) = controller.answer() else {
        panic!("UX-11")
    };
    assert_eq!(
        controller.text().contains("one key"),
        answer.controllers.len() == 1
    );

    let keys = asked
        .ask(&["security", "keys"], SecurityQuestion::Keys {})
        .await;
    let TypedAnswer::Keys(answer) = keys.answer() else {
        panic!("UX-12")
    };
    let holds = |role: KeyRole| {
        answer
            .keys
            .iter()
            .any(|key| key.roles.iter().any(|held| held.role == role))
    };
    assert!(holds(KeyRole::Device) && holds(KeyRole::Controller) && holds(KeyRole::RecoverySigner));

    let verification = asked
        .ask(
            &["security", "verification", &space_id],
            SecurityQuestion::Verification { space },
        )
        .await;
    assert!(matches!(
        verification.answer(),
        TypedAnswer::Verification(answer) if !answer.sending_stopped
    ));

    let burn = asked
        .ask(
            &["security", "burn", &left],
            SecurityQuestion::Burn { message: shared },
        )
        .await;
    assert!(matches!(
        burn.answer(),
        TypedAnswer::Burn(answer) if answer.permitted == answer.outcome.is_none()
    ));

    assert!(burn.text().contains("Link holders who acquired"));
    assert!(burn.text().contains("link L1"));

    // `rtk device` alone answers what losing the recovery code costs; nobody saved it yet.
    let loss = asked
        .ask(&["device"], SecurityQuestion::RecoveryLoss {})
        .await;
    let TypedAnswer::Loss(answer) = loss.answer() else {
        panic!("UX-16")
    };
    assert_eq!(answer.live_devices, [device]);
    assert!(answer.recovery_signer.is_some() && answer.code_unreleased);
    assert!(
        answer
            .lost
            .iter()
            .any(|line| line.contains("note-to-self space")),
        "{answer:?}"
    );
    assert!(loss.text().starts_with(&recovery_loss("the recovery code")));

    let (status, schema) = asked.daemon.cli(&["reconcile", "--schema"], None).await;
    assert!(status.success(), "{schema}");
    for field in ["request", "attempt", "resolution", "note"] {
        assert!(schema["properties"][field].is_object(), "{field}: {schema}");
    }
    let inbox = asked
        .ask(
            &["reconcile"],
            SecurityQuestion::OutcomeUnknown { space: None },
        )
        .await;
    assert!(matches!(
        inbox.answer(),
        TypedAnswer::OutcomeUnknown(answer) if answer.effects.is_empty()
    ));

    // A message takes effect in the space itself. There is nothing to settle about one, and nobody
    // is asked to decide it.
    let request = completed(
        asked
            .daemon
            .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                budget_claim: None,
                role: None,
                independently_reproducible_evidence: false,
                space,
                thread: completed(
                    asked
                        .daemon
                        .call::<ops::ThreadList>(&PageRequest {
                            space: Some(space),
                            ..Default::default()
                        })
                        .await,
                )
                .items[0]
                    .thread,
                request: RequestId::from_bytes([70; 16]),
                operation: "send".into(),
                args: serde_json::json!({"text": "work"}),
                capability_ref: None,
                parent_request: None,
                deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(DurationMs::from_mins(10)),
                wake: WakeLevel::None,
                targets: vec![],
                idempotency_key: RequestId::from_bytes([71; 16]),
            })
            .await,
    )
    .request;
    let resolution = serde_json::json!({
        "request": request,
        "attempt": null,
        "resolution": rtk_proto::Resolution::ConfirmedDone,
        "note": "",
    })
    .to_string();
    let (status, reply) = asked
        .daemon
        .cli(&["reconcile", "--args", &resolution], None)
        .await;
    assert!(!status.success(), "{reply}");
    assert_eq!(reply["reply"]["outcome"], "capability-absent", "{reply}");
    assert!(reply["reply"]["proposal_id"].is_null(), "{reply}");
    let reason = reply["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("nothing to reconcile"), "{reason}");

    let all = asked
        .ask(
            &["security", "guarantee", &space_id],
            SecurityQuestion::Guarantee {
                space,
                guarantee: None,
            },
        )
        .await;
    for line in [
        "Monetary budget slices",
        "Sealed locator targets",
        "Pass-through uses are reveal-equivalent",
        "T-ROOT",
        "Sequencer equivocation (verified)",
        "whether the header is truthful",
        "whether a person, an operator or a model",
        "compare sequence continuity and witnessed checkpoints",
        "a final message withheld from every member",
        "Maximum overshoot: no bound",
    ] {
        assert!(all.text().contains(line), "missing {line}");
    }
    // PRD §3.2, §3.9: every condition names what was looked at here, or why nobody can look.
    let TypedAnswer::Guarantee(answer) = all.answer() else {
        panic!("a guarantee answer")
    };
    for line in &answer.guarantees {
        for fact in [&line.scope, &line.issuer, &line.failure_mode] {
            assert!(!fact.is_empty() && all.text().contains(fact), "{}", line.id);
        }
        for (name, holds) in &line.conditions {
            let basis = &line.bases[name];
            assert_ne!(basis.seen, "not observed here", "{}: {name}", line.id);
            let hidden = rtk_labels::basis::UNOBSERVABLE
                .iter()
                .any(|(hidden, _)| hidden == name);
            assert_eq!(!basis.observable, hidden, "{}: {name}", line.id);
            assert!(!hidden || *holds != Some(true), "{}: {name}", line.id);
            assert_eq!(basis.at.is_some(), basis.age.is_some(), "{name}");
            if *holds == Some(true) {
                assert!(basis.observable, "{}: {name}", line.id);
            }
        }
        if line.in_force == Some(true) {
            assert!(line.conditions.values().all(|holds| *holds == Some(true)));
        }
    }
    // This daemon's own server keeps its journals beside its database, and says so itself: what
    // rests on an independent journal is unavailable, by an observation with an age and a bound.
    let journal = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        loop {
            let answer = completed(
                asked
                    .daemon
                    .call::<ops::SecurityAnswer>(&SecurityQuestion::Guarantee {
                        space,
                        guarantee: Some("authority-journal".into()),
                    })
                    .await,
            );
            let TypedAnswer::Guarantee(answer) = answer.answer() else {
                panic!("a guarantee answer")
            };
            let line = answer.guarantees[0].clone();
            if line.conditions[rtk_labels::basis::JOURNAL_DURABLE].is_some() {
                break line;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the server's report about its journals is read");
    assert_eq!(journal.in_force, Some(false));
    assert_eq!(journal.issuer, "the independent authority journal");
    assert_eq!(
        journal.scope,
        "authority events and primary-store application"
    );
    let basis = &journal.bases[rtk_labels::basis::JOURNAL_DURABLE];
    let effects = completed(
        asked
            .daemon
            .call::<ops::SecurityAnswer>(&SecurityQuestion::Guarantee {
                space,
                guarantee: Some("effects".into()),
            })
            .await,
    );
    let TypedAnswer::Guarantee(effects) = effects.answer() else {
        panic!("a guarantee answer")
    };
    let effects = &effects.guarantees[0];
    let retention = "bound:dedup-retention";
    assert_eq!(effects.conditions[retention], Some(true));
    assert!(effects.bases[retention].seen.contains("2592000000ms"));
    assert!(effects.bases[retention].age.is_some());
    assert!(basis.seen.contains("beside its database"), "{basis}");
    assert!(basis.age.is_some() && basis.bound.is_some(), "{basis:?}");

    let guarantee = asked
        .ask(
            &[
                "security",
                "guarantee",
                &space_id,
                "--guarantee",
                "burn-and-expiry",
            ],
            SecurityQuestion::Guarantee {
                space,
                guarantee: Some("burn-and-expiry".into()),
            },
        )
        .await;
    assert!(matches!(
        guarantee.answer(),
        TypedAnswer::Guarantee(answer) if answer.guarantees.len() == 3
    ));
    for phrase in [
        "enforced within compliant software",
        "advisory",
        "enforced-conditional",
    ] {
        assert!(guarantee.text().contains(phrase), "{}", guarantee.text());
    }
    let trace = completed(
        asked
            .daemon
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Message(shared),
                diagram: false,
            })
            .await,
    );
    let detail = trace.detail.unwrap().to_string();
    assert!(
        detail.contains("indistinguishable from ordinary delay"),
        "{detail}"
    );
    assert!(detail.contains("does not show deletion"), "{detail}");

    // The custodian answers for a secret and the authority journal for a revocation: a handle
    // or an ID that names neither is an error, not an empty answer.
    for arguments in [
        ["security", "secret", "secret:aaaaaaaaaaaaaaaaaaaaaaaaaa"],
        ["security", "revocation", "00000000000000000000000000000000"],
    ] {
        let (status, reply) = asked.daemon.cli(&arguments, None).await;
        assert!(!status.success(), "{reply}");
        assert_eq!(reply["reply"]["outcome"], "not-found", "{reply}");
    }
    let burned = completed(
        asked
            .daemon
            .call::<ops::Burn>(&BurnRequest {
                message: shared,
                preserve_for_report: Some(false),
            })
            .await,
    );
    let disclosure = burned.disclosures.expect("a readable message");
    assert_eq!(disclosure.declared[0].path, "link L1");
    assert!(
        disclosure
            .limits
            .iter()
            .any(|line| line.contains("Link holders who acquired"))
    );
    asked.seen.sort();
    asked.seen.dedup();
    assert_eq!(asked.seen.len(), 16);

    // A restart with an unreadable primary leaves the endpoint and its own
    // committed declarations available. Nobody here knows if the link still works.
    use std::os::unix::fs::PermissionsExt;
    drop(asked.daemon.process.take());
    let primary = asked.daemon.state.path().join("broker/primary.db");
    std::fs::set_permissions(&primary, std::fs::Permissions::from_mode(0o000)).unwrap();
    asked.daemon.restart().await;
    let offline = asked
        .ask(
            &["security", "link", &inbound.to_string()],
            SecurityQuestion::Link { link: inbound },
        )
        .await;
    std::fs::set_permissions(primary, std::fs::Permissions::from_mode(0o600)).unwrap();
    let TypedAnswer::Link(panel) = offline.answer() else {
        panic!("UX-7 offline")
    };
    assert_eq!(panel.uses_allowed, Some(3));
    assert_eq!(
        (panel.live, panel.fetches, panel.redemptions),
        (None, None, None)
    );
    assert!(offline.text().contains("may still be able to open"));
    assert!(
        offline
            .not_established()
            .iter()
            .any(|line| line.contains("sequencer"))
    );
}

fn refused_with(response: Response<RehearseResult>) -> Outcome {
    match response.reply {
        Reply::Reported { outcome, .. } => outcome,
        Reply::Completed { result } => panic!("the rehearsal ran: {result:?}"),
    }
}

/// PRD §2 P15, §17.2: what `rtk rehearse` does, a client of the local API can ask for as well.
/// The daemon carries no scenario and runs the `rtk` of its package.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_of_the_local_api_rehearses_as_the_command_does() {
    let mut daemon = Daemon::start().await;
    let ask = |scenario: &str| RehearseRequest {
        scenario: scenario.into(),
        seed: 7,
        runs: 2,
        backend: RehearsalBackend::Sqlite,
    };
    // The test's own build of `rtkd` has no `rtk` beside it.
    let refused = daemon.call::<ops::Rehearse>(&ask("H-RPL-12")).await;
    assert_eq!(refused_with(refused), Outcome::TargetUnavailable);

    let programs = tempfile::tempdir().unwrap();
    daemon.restart_as_installed(programs.path()).await;
    let by_api = completed(daemon.call::<ops::Rehearse>(&ask("H-RPL-12")).await);
    assert!(by_api.passed);
    let rows: Vec<_> = by_api
        .scenarios
        .iter()
        .map(|row| (row.scenario.as_str(), row.seed, row.passed))
        .collect();
    assert_eq!(rows, [("H-RPL-12", 7, true), ("H-RPL-12", 8, true)]);
    let command = [
        "rehearse",
        "--scenario",
        "H-RPL-12",
        "--seed",
        "7",
        "--seeds",
        "2",
    ];
    let (status, reply) = daemon.cli(&command, None).await;
    assert!(status.success(), "{reply}");
    let by_cli: RehearseResult = completed(serde_json::from_value(reply).unwrap());
    assert_eq!(by_cli, by_api);
    // A name cannot carry another option to the program.
    for scenario in ["H-NONE-1", "--help"] {
        let refused = daemon.call::<ops::Rehearse>(&ask(scenario)).await;
        assert_eq!(refused_with(refused), Outcome::NotFound, "{scenario}");
    }
}
