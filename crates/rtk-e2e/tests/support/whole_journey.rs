//! PRD §21.3. Two installed executors, one sequencer, two witnesses and independent HTTP
//! observations. The extension exercises keyed HTTP, not custody (see the coverage table).
use super::*;
use common::{Backend, Env, Stores};
use rtk_env::Clock;
use rtk_proto::Scope;
use rtk_testkit::{ExternalFake, ExternalMode, ExternalRequest};
use std::{net::SocketAddr, path::Path, time::Duration};
use support::Process;

#[path = "join.rs"]
mod join;
#[path = "revocation.rs"]
mod revocation;
#[expect(
    dead_code,
    reason = "only canonical uses the second broker and its object endpoint"
)]
#[path = "journey_storage.rs"]
mod storage;
use revocation::{denied, revoke};

const ARGUMENT: &str = "choose-the-blue-crate";
const MESSAGE: &str = "warehouse dispatch";
const KEYED: &str = "test.net.pinned";
const UNKEYED: &str = "test.net.dispatch";

// PB1 and PB2 precede the external action, so neither supplies the restore precondition.
// PB3 and PB4 distinguish an unfinished attempt from a recorded outcome. PB5 also
// exercises a tolerated duplicate after a lost answer, before the restore. In the unsynced
// cases nobody restored anything: the database's volume acknowledged writes and lost them (§15.4).
macro_rules! cases {
    ($($name:ident, $backend:ident, $pb:literal $(, $loss:ident)?);+ $(;)?) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            for (package, name) in [("rtk-cli","rtk"), ("rtkd","rtkd"), ("rtk-broker","rtk-broker")] {
                support::binary(package, name).await;
            }
            let start = std::time::Instant::now();
            let result = tokio::time::timeout(Duration::from_secs(240), journey(Backend::$backend, $pb, [$(Loss::$loss,)? Loss::Restore][0])).await;
            eprintln!("{} after binary setup: {:?}", stringify!($name), start.elapsed());
            result.expect(concat!(stringify!($name), " exceeded 240 seconds; see last step"));
        }
    )+};
}
cases! {
    sqlite_pb1, Sqlite, 1;
    sqlite_pb2, Sqlite, 2;
    sqlite_pb3, Sqlite, 3;
    sqlite_pb4, Sqlite, 4;
    sqlite_pb5, Sqlite, 5;
    postgres_pb1, Postgres, 1;
    postgres_pb2, Postgres, 2;
    postgres_pb3, Postgres, 3;
    postgres_pb4, Postgres, 4;
    postgres_pb5, Postgres, 5;
    sqlite_pb3_unsynced, Sqlite, 3, Unsynced;
    sqlite_pb5_unsynced, Sqlite, 5, Unsynced;
    postgres_pb3_unsynced, Postgres, 3, Unsynced;
}

/// How the broker comes to go on from its earlier files.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Loss {
    /// Its operator restored a backup, and says so.
    Restore,
    /// Its database's volume lost everything since the last write that truly reached the disk.
    /// It starts again as after any other crash: nothing tells it.
    Unsynced,
}

async fn journey(backend: Backend, pb: u8, loss: Loss) {
    eprintln!("PB{pb} {backend:?}: provision A, B, broker and independent journals");
    let env = Env::new(backend)
        .await
        .expect("PostgreSQL required for this case");
    let lost = pb == 4;
    let journals = storage::Journals::start(&env).await;
    let (mut agents, broker, remote) =
        provisioned::journal_team(&env, lost, &|path| journals.configure(path)).await;
    let address: SocketAddr = remote
        .strip_prefix("wss://")
        .unwrap()
        .strip_suffix("/v1/ws")
        .unwrap()
        .parse()
        .unwrap();
    let ignores_keys = pb == 2;
    let stance = if pb == 5 {
        E3Stance::AtLeastOnce
    } else {
        E3Stance::AtMostOnce
    };
    let keyed = ExternalFake::start(
        &env.ca,
        if ignores_keys {
            ExternalMode::NonConforming
        } else {
            ExternalMode::Conforming {
                retention: Duration::from_secs(30 * 86400),
            }
        },
    )
    .await;
    let plain = ExternalFake::start(&env.ca, ExternalMode::NonConforming).await;
    let origins = [
        origin_of(&keyed.effect_url()),
        origin_of(&plain.effect_url()),
    ];
    let module = operations(&keyed, &plain, &origins, stance);
    for agent in &mut agents {
        provision_with_network(
            agent.state.path(),
            vec![module.clone()],
            unhurried(),
            rtkd_core::extension::NetworkProvision {
                ca: vec![env.ca.cert_der().to_vec()],
                internal: origins
                    .iter()
                    .map(|s| (s.clone(), vec![address.ip()]))
                    .collect(),
            },
        );
        agent.restart().await;
    }
    let b = agents.pop().unwrap();
    let a = agents.pop().unwrap();

    let b_id = attach(&b, &remote).await;
    let a_id = attach(&a, &remote).await;
    assert_ne!(a_id.principal, b_id.principal);
    assert_ne!(a_id.device, b_id.device);
    assert!(!a_id.embedded_broker && !b_id.embedded_broker);
    assert_ne!(
        a.process.as_ref().unwrap().child.id(),
        b.process.as_ref().unwrap().child.id()
    );
    let controller = if lost {
        eprintln!("PB4: enroll B's other device before creating the space");
        Some(org_daemons::phone_of(&b, &env.path("controller")).await)
    } else {
        None
    };
    let space = join::space(&b, rtk_types::Confidentiality::Sealed, vec![]).await;
    join::admit(&b, &a, space).await;
    let thread = main_thread(&b, space).await;
    let mut b = Endpoint {
        daemon: b,
        space,
        thread,
        principal: b_id.principal,
    };
    let mut a = Endpoint {
        daemon: a,
        space,
        thread,
        principal: a_id.principal,
    };
    let mut reader = if lost {
        // A will have observed a newer primary than the one we restore.
        // Keep a separate space member offline across the two attempts.
        let mut daemon = agents.pop().unwrap();
        let identity = attach(&daemon, &remote).await;
        assert_ne!(identity.principal, a.principal);
        assert_ne!(identity.principal, b.principal);
        join::admit(&b.daemon, &daemon, space).await;
        let role = b
            .daemon
            .call::<ops::RoleCreate>(&RoleWriteRequest {
                space,
                role: "settler".into(),
                if_generation: Generation(0),
                rights: vec!["reconcile".parse().unwrap()],
                constraints: vec![],
                holders: vec![identity.principal],
                parents: vec![],
                expires: None,
                reason: "inspect the restored claims from another device".into(),
                stop: vec![],
            })
            .await;
        assert_eq!(
            role.reply.outcome(),
            Some(&Outcome::DurablyQueued),
            "{role:?}"
        );
        drop(daemon.process.take());
        Some(Endpoint {
            daemon,
            space,
            thread,
            principal: identity.principal,
        })
    } else {
        None
    };
    for principal in [b.principal, a.principal] {
        completed(
            b.daemon
                .call::<ops::ExtAuthorize>(&ExtensionAuthorizeRequest {
                    space,
                    principal,
                    rights: [
                        "test:run",
                        "ext:install",
                        "ext:grant:network",
                        "ext:grant:output",
                    ]
                    .into_iter()
                    .map(|right| right.parse().unwrap())
                    .collect(),
                })
                .await,
        );
    }
    let installed = b.install_namespace("test.net").await;
    eprintln!("E1: repeat the send and observe just one sequence at the peer");
    assert!(completed_send(&b.daemon, space, MESSAGE).await);
    assert!(completed_send(&b.daemon, space, MESSAGE).await);
    let original = one_message(&a).await;
    assert_eq!(one_message(&b).await, original);

    eprintln!("E2: lose A's answer, let B look up the same effect");
    let keyed_id = b
        .submit_to(KEYED, 10, serde_json::json!({"order": ARGUMENT}))
        .await;
    a.daemon.restart_with_failpoints("executor.pb3=crash").await;
    attach(&a.daemon, &remote).await;
    let (grants, _) = prepare(&a, &b, keyed_id, KEYED, &origins[0]).await;
    let expiry = claim(&a, &b, keyed_id, 1).await;
    crash(&mut a, keyed_id, grants, 3).await;
    assert_eq!(keyed.counts().performed, 1, "A reached the keyed provider");
    take_over(&b, keyed_id, expiry).await;
    // Ask what the broker knows under B's new generation. A's sealed copy alone
    // cannot establish a complete journal (§10.4), especially for a negative lookup.
    let opening = explain(&b, ExplainTarget::Request(keyed_id)).await;
    check_attempts(&opening, keyed_id, None);
    let first = opening.attempts[0].record.decode().unwrap();
    assert_eq!(first.executor, a_id.device);
    assert_eq!(first.claim_generation, Generation(1));
    assert!(
        opening.outcomes.is_empty(),
        "A crashed before recording an outcome"
    );
    let grants = b
        .network_grants(&installed, &origins[0], 30, keyed_id)
        .await;
    let completion = b.invoke(keyed_id, grants).await;
    let counts = keyed.counts();
    eprintln!(
        "B's E2 invocation: {:?}, provider: {counts:?}",
        completion.outcome()
    );
    let history = keyed.requests();
    let key = effect_key(&history);
    assert!(counts.lookups > 0, "B must ask about A's effect");
    for request in &history {
        match request {
            ExternalRequest::Lookup(k) | ExternalRequest::Send(Some(k)) => assert_eq!(k, key),
            ExternalRequest::Send(None) => panic!("unkeyed E2 send"),
        }
    }
    if !ignores_keys {
        assert_eq!(counts.performed, 1, "conforming provider duplicated E2");
    }
    // Keep the exact pre-backup result even on refusal. A failed E2 lookup must
    // fail this case, but does not prevent exercising the independent E3 cut.
    let before = b
        .daemon
        .cli(
            &[
                "explain",
                "--args",
                &explain_args(ExplainTarget::Request(keyed_id)),
            ],
            None,
        )
        .await;
    eprintln!("pre-backup E2 explanation: {}", before.0);

    eprintln!("E3: arm PB{pb}, retain the request in the primary backup");
    a.daemon
        .restart_with_failpoints(&format!("executor.pb{pb}=crash"))
        .await;
    attach(&a.daemon, &remote).await;
    let request = b
        .submit_to(UNKEYED, 50, serde_json::json!({"order":ARGUMENT}))
        .await;
    let (grants, _) = prepare(&a, &b, request, UNKEYED, &origins[1]).await;
    let expires = claim(&a, &b, request, 1).await;
    drop(b.daemon.process.take());
    drop(broker);
    let earlier = journals.evidence(space);
    let prior = env
        .query_count(
            common::Db::Primary,
            "SELECT position FROM journal_progress WHERE kind = 'evidence' AND scope = $1",
            &[common::SqlParam::Bytes(
                rtk_codec::to_vec(&Scope::Space(space)).unwrap(),
            )],
        )
        .await;
    let backup = storage::backup(&env, address).await;
    let broker = storage::restart(&env, address, None, false, "Serving").await;
    attach(&a.daemon, &remote).await;
    if pb == 5 {
        plain.queue(rtk_testkit::Disposition::DropAfter);
    }
    crash(&mut a, request, grants, pb).await;
    let performed = plain.counts().performed;
    assert_eq!(
        performed,
        match pb {
            1 | 2 => 0,
            5 => 2,
            _ => 1,
        },
        "provider effects at PB{pb}"
    );
    drop(broker);
    eprintln!("PB-B: revoke between A and B, check replay before service");
    let phone = revoke(&env, address).await;
    let broker = storage::restart(&env, address, None, false, "Serving").await;
    denied(&env, address, &phone).await;
    let _broker = if pb >= 3 {
        let told = loss == Loss::Restore;
        eprintln!("back to the pre-attempt primary; told = {told}, lost evidence = {lost}");
        journals
            .wait_for_heads(space, phone.principal, u64::try_from(prior).unwrap())
            .await;
        drop(broker);
        match loss {
            Loss::Restore => storage::restore(&env, &backup),
            Loss::Unsynced => storage::lose_writes(&env, &backup),
        }
        let complete = journals.evidence(space);
        if lost {
            journals.replace_evidence(earlier);
        }
        let restored = storage::restart(
            &env,
            address,
            None,
            told,
            if lost { "FailClosed" } else { "Serving" },
        )
        .await;
        denied(&env, address, &phone).await;
        if lost {
            let expected = format!(
                "evidence-gap space={space} request={request} outcome=outcome-unknown: evidence-gap"
            );
            until("broker identifies this exact lost attempt", || async {
                String::from_utf8_lossy(&restored.stdout())
                    .lines()
                    .any(|line| line == expected)
            })
            .await;
            // §19 step 3 prohibits claims until the operator has recovered the missing
            // objects. That repair must not silently erase the durable gap decision.
            drop(restored);
            journals.replace_evidence(complete);
            storage::restart(&env, address, None, false, "Serving").await
        } else {
            restored
        }
    } else {
        broker
    };
    eprintln!("B: take over, account for the attempt and reconcile");
    b.daemon.restart().await;
    attach(&b.daemon, &remote).await;
    take_over(&b, request, expires).await;
    eprintln!("B: inspect the restored attempt");
    let recovered = explain(&b, ExplainTarget::Request(request)).await;
    if lost {
        assert!(
            recovered.denials.iter().any(|d| d.outcome
                == Outcome::OutcomeUnknown {
                    reason: Some(rtk_types::UnknownReason::EvidenceGap)
                }),
            "{recovered:?}"
        );
        let installed = b.install_namespace("test.net").await;
        let grants = b
            .grants_for(UNKEYED, &installed, &origins[1], 70, request)
            .await;
        assert_eq!(
            outcome_of(b.invoke(request, grants).await),
            Outcome::OutcomeUnknown {
                reason: Some(rtk_types::UnknownReason::EvidenceGap)
            }
        );
        let reader = reader.as_mut().unwrap();
        reader.daemon.restart().await;
        attach(&reader.daemon, &remote).await;
        until("the offline reader catches up to the request", || async {
            matches!(
                reader
                    .daemon
                    .call::<ops::RequestGet>(&RequestRef { space, request })
                    .await
                    .reply,
                Reply::Completed {
                    result: RequestDetail {
                        request: Some(ReadableMessage::Readable { .. }),
                        ..
                    }
                }
            )
        })
        .await;
        let other = pending(reader, request)
            .await
            .expect("separate reader sees the gap");
        assert!(other.may_reconcile && other.evidence_gap, "{other:?}");
        // The restored PB4 journal contains A's one original attempt,
        // independently of what the inbox and the proposal say about it.
        check_attempts(&recovered, request, Some(stance));
        assert_eq!(recovered.attempts.len(), 1);
        let original_attempt = recovered.attempts[0].record.decode().unwrap();
        assert_eq!(original_attempt.executor, a_id.device);
        assert_eq!(other.attempt, Some(original_attempt.attempt_id));
        eprintln!("PB4: request confirmation on the separate device");
        let proposal = reconcile(&b, request, true, true).await.unwrap();
        let approved_attempt = Box::pin(settle_gap(
            &b,
            request,
            proposal,
            controller.as_ref().unwrap(),
        ))
        .await;
        assert_eq!(approved_attempt, Some(original_attempt.attempt_id));
        until("the other reader sees the decision", || async {
            pending(reader, request).await.is_none()
        })
        .await;
        eprintln!("PB4: restart B and check the proposal and reconciliation inbox");
        b.daemon.restart().await;
        let resumed = attach(&b.daemon, &remote).await;
        assert_eq!(
            (resumed.principal, resumed.device),
            (b_id.principal, b_id.device)
        );
        let gone = b
            .daemon
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await;
        assert_eq!(gone.reply.outcome(), Some(&Outcome::NotFound), "{gone:?}");
        assert!(
            pending(&b, request).await.is_none(),
            "gap reopened on restart"
        );
        let settled = explain(&b, ExplainTarget::Request(request)).await;
        let detail = settled.detail.as_ref().expect("restored request details");
        let decisions = detail["request"]["reconciliations"]
            .as_array()
            .expect("the decision survives restart");
        assert_eq!(decisions.len(), 1);
        assert_eq!(
            decisions[0].get("attempt"),
            Some(&serde_json::json!(approved_attempt))
        );
        assert_eq!(
            decisions[0]["resolution"],
            serde_json::json!(rtk_proto::Resolution::ConfirmedDone)
        );
        assert!(
            !settled
                .denials
                .iter()
                .any(|d| matches!(d.outcome, Outcome::OutcomeUnknown { .. }))
        );
    } else {
        if pb == 1 {
            assert!(recovered.attempts.is_empty());
        } else {
            check_attempts(&recovered, request, Some(stance));
            let attempt = recovered.attempts[0].record.decode().unwrap();
            assert_eq!(attempt.executor, a_id.device);
            assert_ne!(
                attempt.args_commitment, first.args_commitment,
                "equal arguments under different effects"
            );
            assert_eq!(
                recovered.outcomes.is_empty(),
                pb < 4,
                "wrong side of outcome append"
            );
        }
        let installed = b.install_namespace("test.net").await;
        let grants = b
            .grants_for(UNKEYED, &installed, &origins[1], 70, request)
            .await;
        let reply = b.invoke(request, grants).await;
        if matches!(pb, 2 | 3) {
            assert_eq!(outcome_of(reply), Outcome::OutcomeUnknown { reason: None });
            assert!(reconcile(&b, request, pb == 3, false).await.is_none());
        } else if pb == 5 {
            // Restoring the pre-call primary lost the sealed details. The
            // journal below confirms Done, but nothing can say what the call returned.
            let Reply::Completed { result } = reply else {
                panic!("the call was made and is reported otherwise: {reply:?}")
            };
            assert!(result.answer_unavailable, "{result:?}");
            assert_eq!(result.value, None);
            check_result(&b, request, performed.saturating_sub(1), true).await;
        } else {
            completed_invocation(reply);
            check_result(&b, request, performed.saturating_sub(1), false).await;
        }
        let final_trace = explain(&b, ExplainTarget::Request(request)).await;
        check_attempts(&final_trace, request, Some(stance));
        if matches!(pb, 2 | 3) {
            let decision = if pb == 2 {
                rtk_proto::Resolution::ConfirmedNotDone
            } else {
                rtk_proto::Resolution::ConfirmedDone
            };
            let detail = serde_json::to_string(&final_trace.detail).unwrap();
            assert!(
                detail.contains(&serde_json::to_string(&decision).unwrap()),
                "explain must distinguish the two reconciler decisions: {detail}"
            );
        } else {
            assert!(
                final_trace
                    .outcomes
                    .iter()
                    .any(|r| r.decode().unwrap().status == rtk_proto::OutcomeStatus::Done)
            );
            assert_eq!(
                final_trace.detail.unwrap()["request"]["possible_duplicates"],
                performed.saturating_sub(1)
            );
        }
    }
    assert_eq!(
        plain.counts().performed,
        performed + u64::from(pb == 1),
        "no silent E3 retry"
    );
    assert_eq!(keyed.counts().performed, counts.performed);
    assert_eq!(one_message(&b).await, original);
    explain(&b, ExplainTarget::Message(original)).await;
    denied(&env, address, &phone).await;
    completed_invocation(completion);
    assert_eq!(counts.performed, 1 + counts.duplicates);
    if ignores_keys {
        assert_redrive(&history);
        assert_eq!(
            counts.duplicates, 1,
            "exercise a provider that forgets its keys"
        );
    } else {
        assert_eq!(counts.duplicates, 0);
    }
    let before = read_explanation(ExplainTarget::Request(keyed_id), before);
    check_attempts(&before, keyed_id, None);
    assert_eq!(before.attempts[0], opening.attempts[0]);
    assert!(
        before
            .outcomes
            .iter()
            .any(|entry| entry.decode().unwrap().status == rtk_proto::OutcomeStatus::Done)
    );
    let after = explain(&b, ExplainTarget::Request(keyed_id)).await;
    assert_eq!(after.attempts, before.attempts);
    assert_eq!(after.outcomes, before.outcomes);
    check_result(&b, keyed_id, counts.duplicates, false).await;
    assert_eq!(
        before.detail.unwrap()["request"]["possible_duplicates"],
        counts.duplicates
    );
    if pb == 1 {
        let attempts = explain(&b, ExplainTarget::Request(request)).await.attempts;
        let [attempt] = attempts.as_slice() else {
            panic!("B's one attempt: {attempts:?}")
        };
        let record = attempt.record.decode().unwrap();
        drop(b.daemon.process.take());
        arguments_stay_unknown(&b, record, &journals.evidence(space)).await;
    }
}

/// PRD §10.3, §21.3. The operator holds the journal, knows the operation and its destination and has
/// a short list of what the argument can be. Without the key that only the members hold, no entry
/// of the list fits the commitment better than another. With the key the same check finds it.
async fn arguments_stay_unknown(
    b: &Endpoint,
    record: rtk_proto::AttemptRecord,
    journal: &storage::Evidence,
) {
    let state = b.daemon.state.path();
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let endpoint = runtime.endpoint();
    let cell_key = endpoint.device_key();
    let asked = rtk_proto::UseRequest {
        handle: rtk_types::SecretHandleId::from_bytes([0; 16]),
        use_name: String::new(),
        parameters: Vec::new(),
        space: b.space,
        request_id: record.request_id,
        effect: rtk_proto::UseEffect::Journaled {
            class: rtk_proto::ExternalClass::E3,
            attempt_id: record.attempt_id,
            ext_key: rtk_proto::ExtKey([0; 32]),
            claim_generation: None,
        },
        clause: String::new(),
        nonce: [0; 32],
        cell_key,
        attestation: Vec::new(),
        on_behalf_of: None,
    };
    let sequencer = endpoint.sequencer_key(b.space).await.unwrap();
    let mut proof = endpoint.attempt_proof(&asked).await.unwrap().unwrap();
    let guesses = ["choose-the-pink-crate", "choose-the-grey-crate", ARGUMENT].map(|guess| {
        let at = proof.opening.args.windows(ARGUMENT.len());
        let at = at.into_iter().position(|part| part == ARGUMENT.as_bytes());
        let mut args = proof.opening.args.clone();
        let at = at.expect("the argument as the request carries it");
        args[at..at + guess.len()].copy_from_slice(guess.as_bytes());
        args
    });
    // Who holds the key tells the one that was meant from the others.
    let fits = guesses.each_ref().map(|args| {
        proof.opening.args.clone_from(args);
        proof.verify(&sequencer, &cell_key).is_ok()
    });
    assert_eq!(fits, [false, false, true]);

    // Whatever stands in the journal, in any position, is tried as the key, and so is what
    // everybody knows.
    let target = rtk_proto::custody::bound_target(&proof.opening.target, None).into_owned();
    let mut keys: std::collections::BTreeSet<[u8; 32]> = [
        [0; 32],
        rtk_crypto::sha256(b.space.as_bytes()),
        rtk_crypto::sha256(record.request_id.as_bytes()),
        rtk_crypto::sha256(record.attempt_id.as_bytes()),
    ]
    .into();
    for object in journal.objects() {
        assert!(
            !object
                .windows(ARGUMENT.len())
                .any(|part| part == ARGUMENT.as_bytes())
        );
        keys.extend(
            object
                .windows(32)
                .map(|part| <[u8; 32]>::try_from(part).unwrap()),
        );
    }
    assert!(keys.len() > 1000, "the journal was read");
    for args in &guesses {
        let plain = (
            proof.opening.op.as_str(),
            args.as_slice(),
            target.as_str(),
            &record.effect_id.as_bytes()[..],
        );
        let digest = rtk_crypto::sha256(&rtk_codec::to_vec(&plain).unwrap());
        assert_ne!(digest, record.args_commitment.0, "no key at all");
        for key in &keys {
            let tried = rtk_crypto::args_commitment(
                &rtk_crypto::EffectKey::from_bytes(*key),
                &proof.opening.op,
                args.as_slice(),
                target.as_str(),
                &record.effect_id,
            )
            .unwrap();
            assert_ne!(tried, record.args_commitment.0, "the journal holds the key");
        }
    }
}

fn operations(
    keyed: &ExternalFake,
    plain: &ExternalFake,
    origins: &[String],
    stance: E3Stance,
) -> ExtensionPackage {
    let module = network_module(
        &[
            ("pinned", &keyed.effect_url(), 4096),
            ("dispatch", &plain.effect_url(), 4096),
        ],
        origins,
        b'j',
        &[200],
    );
    let mut definition = module.manifest;
    let keyed_op = &mut definition.operations[0];
    keyed_op.effect_class = Some(EffectClass::E2);
    keyed_op.outcome_lookup = Some(keyed.outcome_url(""));
    keyed_op.external_retention = Some(DurationMs::from_days(30));
    let plain_op = &mut definition.operations[1];
    plain_op.effect_class = Some(EffectClass::E3);
    plain_op.e3_stance = stance;
    plain_op.duplicate_tolerant = stance == E3Stance::AtLeastOnce;
    ExtensionPackage::sign(definition, module.wasm, &signer()).unwrap()
}

async fn until(what: &str, mut ready: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(15), async {
        while !ready().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out: {what}"));
}

async fn attach(daemon: &Daemon, remote: &str) -> UpResult {
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.to_owned()),
                display_name: None,
            })
            .await,
    )
}

async fn one_message(e: &Endpoint) -> rtk_types::MessageRef {
    let query = SearchRequest {
        space: Some(e.space),
        query: MESSAGE.into(),
        page: PageRequest {
            space: Some(e.space),
            limit: 10,
            cursor: None,
        },
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let found = completed(e.daemon.call::<ops::MessageSearch>(&query).await);
            if !found.items.is_empty() {
                assert_eq!(found.items.len(), 1, "duplicate E1");
                assert_eq!(found.items[0].text.as_deref(), Some(MESSAGE));
                return found.items[0].message;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("peer receives E1")
}

async fn prepare(
    a: &Endpoint,
    b: &Endpoint,
    request: RequestId,
    operation: &str,
    origin: &str,
) -> (Vec<RequestId>, Generation) {
    let installed = a.install_namespace("test.net").await;
    let grants = b
        .grants_for(
            operation,
            &installed,
            origin,
            if operation == KEYED { 20 } else { 60 },
            request,
        )
        .await;
    for id in [request, grants[0], grants[1]] {
        until("A reads B's request and both grants", || async {
            matches!(
                a.daemon
                    .call::<ops::RequestGet>(&RequestRef {
                        space: a.space,
                        request: id
                    })
                    .await
                    .reply,
                Reply::Completed {
                    result: RequestDetail {
                        request: Some(ReadableMessage::Readable { .. }),
                        ..
                    }
                }
            )
        })
        .await;
    }
    (grants, installed.generation)
}

async fn claim(a: &Endpoint, b: &Endpoint, request: RequestId, generation: u64) -> Timestamp {
    let generation = Generation(generation);
    let claim = completed(
        a.daemon
            .call::<ops::Claim>(&ClaimRequest {
                space: a.space,
                request,
                generation: Some(generation),
                lease: DurationMs::from_secs(12),
            })
            .await,
    );
    assert_eq!(
        (claim.executor, claim.generation),
        (a.principal, generation)
    );
    until("requester observes the sequenced claim", || async {
        let detail = completed(
            b.daemon
                .call::<ops::RequestGet>(&RequestRef {
                    space: b.space,
                    request,
                })
                .await,
        );
        detail
            .claim
            .is_some_and(|c| c.generation == generation && c.expires == claim.expires)
    })
    .await;
    claim.expires
}

async fn take_over(b: &Endpoint, request: RequestId, expires: Timestamp) {
    until("A's lease expires", || async {
        rtk_env::SystemClock.now() >= expires
    })
    .await;
    claim(b, b, request, 2).await;
}

async fn crash(a: &mut Endpoint, request: RequestId, grants: Vec<RequestId>, pb: u8) {
    let mut process = a.daemon.process.take().unwrap();
    eprintln!("invoke {request} with executor.pb{pb}=crash");
    let input = ExtensionInvokeRequest {
        space: a.space,
        request,
        grants,
    };
    let reply = a
        .daemon
        .client
        .call::<ops::ExtInvoke>(&input, Duration::from_secs(15))
        .await;
    assert!(
        reply.is_err(),
        "A returned instead of crashing at PB{pb}: {reply:?}"
    );
    assert!(!process.wait().await.success());
    let log = process.stderr();
    let log = String::from_utf8_lossy(&log);
    assert!(
        log.contains(&format!("rtk failpoint executor.pb{pb}: crash")),
        "wrong exit for PB{pb}: {log}"
    );
}

async fn check_result(b: &Endpoint, request: RequestId, duplicates: u64, unavailable: bool) {
    until("requester reads the completed result", || async {
        let detail = completed(
            b.daemon
                .call::<ops::RequestGet>(&RequestRef {
                    space: b.space,
                    request,
                })
                .await,
        );
        let Some(ReadableMessage::Readable { message }) = detail.result else {
            return false;
        };
        assert_eq!(detail.status.result, Some(message.message));
        let Some(MessageContent::Result {
            request: of,
            status,
            possible_duplicates,
            output_unavailable,
            ..
        }) = message.content
        else {
            panic!("not a result")
        };
        assert_eq!(of, request);
        assert_eq!(status, rtk_proto::ResultStatus::Completed);
        assert!(
            possible_duplicates == duplicates,
            "provider saw {duplicates} duplicates, result reported {possible_duplicates}"
        );
        assert_eq!(output_unavailable, unavailable);
        true
    })
    .await;
}

fn explain_args(target: ExplainTarget) -> String {
    serde_json::to_string(&ExplainRequest {
        target,
        diagram: false,
    })
    .unwrap()
}

async fn explain(b: &Endpoint, target: ExplainTarget) -> ExplainResult {
    let args = explain_args(target.clone());
    read_explanation(
        target,
        b.daemon.cli(&["explain", "--args", &args], None).await,
    )
}

fn read_explanation(
    target: ExplainTarget,
    (status, value): (std::process::ExitStatus, serde_json::Value),
) -> ExplainResult {
    assert!(status.success(), "explain {target:?}: {value}");
    let answer: ExplainResult = completed(serde_json::from_value(value).unwrap());
    assert_eq!(answer.target, target);
    assert!(
        answer
            .lifecycle
            .iter()
            .any(|s| s.stage == TraceStage::Sequenced)
    );
    answer
}

fn check_attempts(trace: &ExplainResult, request: RequestId, stance: Option<E3Stance>) {
    assert!(
        !trace.attempts.is_empty(),
        "missing journal attempt for {request}"
    );
    for attempt in &trace.attempts {
        let record = attempt.record.decode().unwrap();
        assert_eq!(record.request_id, request);
        assert_eq!(attempt.stance, stance);
        assert_eq!(
            record.effect_class,
            if stance.is_some() {
                EffectClass::E3
            } else {
                EffectClass::E2
            }
        );
        let bytes = rtk_codec::to_vec(&record).unwrap();
        assert!(
            !bytes
                .windows(ARGUMENT.len())
                .any(|s| s == ARGUMENT.as_bytes())
        );
    }
    for outcome in &trace.outcomes {
        let record = outcome.decode().unwrap();
        assert_eq!(record.request_id, request);
        assert!(
            trace
                .attempts
                .iter()
                .any(|a| a.record.decode().unwrap().attempt_id == record.attempt_id)
        );
    }
}

async fn pending(b: &Endpoint, request: RequestId) -> Option<rtk_labels::ux::UnknownEffect> {
    let answer = completed(
        b.daemon
            .call::<ops::SecurityAnswer>(&SecurityQuestion::OutcomeUnknown {
                space: Some(b.space),
            })
            .await,
    );
    let rtk_labels::TypedAnswer::OutcomeUnknown(inbox) = answer.answer() else {
        panic!("no reconciliation inbox")
    };
    inbox.effects.iter().find(|e| e.request == request).cloned()
}
async fn reconcile(
    b: &Endpoint,
    request: RequestId,
    done: bool,
    gap: bool,
) -> Option<rtk_types::ProposalId> {
    let unknown = pending(b, request)
        .await
        .expect("B must see A's interrupted work");
    assert!(unknown.may_reconcile);
    assert_eq!(unknown.evidence_gap, gap);
    let resolution = if done {
        rtk_proto::Resolution::ConfirmedDone
    } else {
        rtk_proto::Resolution::ConfirmedNotDone
    };
    let args = serde_json::json!({
        "request":request, "attempt":unknown.attempt, "resolution":resolution,
        "note":"checked against provider receipt book"
    })
    .to_string();
    let (_, answer) = b.daemon.cli(&["reconcile", "--args", &args], None).await;
    if gap {
        assert_eq!(answer["reply"]["outcome"], "ceremony-required", "{answer}");
        assert!(
            pending(b, request).await.is_some(),
            "a token alone cannot close a gap"
        );
        Some(serde_json::from_value(answer["reply"]["proposal_id"].clone()).unwrap())
    } else {
        assert_eq!(answer["reply"]["outcome"], "durably-queued", "{answer}");
        until("resolution removes the item from the inbox", || async {
            pending(b, request).await.is_none()
        })
        .await;
        None
    }
}

/// PRD §20.1 and §21.3. The agent can read the proposal and even repeat its
/// displayed code, but only the separately enrolled device can decide it.
async fn settle_gap(
    b: &Endpoint,
    request: RequestId,
    proposal: rtk_types::ProposalId,
    controller: &second_device::SecondDevice,
) -> Option<rtk_types::AttemptId> {
    let daemon = &b.daemon;
    let id = proposal.to_string();
    let local = org_daemons::reply(daemon, &["confirm", &id]).await;
    let (_, code) = org_daemons::text(&local["reason"])
        .rsplit_once("Code: ")
        .expect("decision code");
    let refused = org_daemons::reply(daemon, &["confirm", &id, "--code", code]).await;
    assert_eq!(refused["outcome"], "separation-required", "{refused}");
    let waiting = pending(b, request)
        .await
        .expect("B alone cannot settle a gap");
    assert!(waiting.evidence_gap);
    let view = completed(
        daemon
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let held = view.proposal.decode().unwrap();
    assert_eq!((held.id, held.principal), (proposal, b.principal));
    let rtk_sdk::TypedDecision::ReconcileEvidenceGap(gap) =
        rtk_sdk::proposal_decision(&held).unwrap()
    else {
        panic!("expected a reconciliation proposal")
    };
    assert_eq!(
        (gap.space, gap.request, gap.attempt),
        (b.space, request, waiting.attempt)
    );
    assert_eq!(gap.resolution, rtk_proto::Resolution::ConfirmedDone);

    eprintln!("PB4: B's enrolled device renders and confirms the same proposal");
    let (shown, answer) = controller.confirm(
        daemon.executable(),
        "confirm",
        &serde_json::to_string(&view).unwrap(),
    );
    let input: ConfirmRequest = serde_json::from_str(&answer).unwrap();
    assert_eq!(input.proposal, proposal);
    let signed = input.confirmation.as_ref().unwrap().decode().unwrap();
    let devices = completed(
        daemon
            .call::<ops::DeviceList>(&PrincipalPageRequest {
                principal: b.principal,
                cursor: None,
                limit: 10,
            })
            .await,
    );
    let other = devices
        .items
        .iter()
        .find(|d| !d.this_device && d.device == signed.statement.device)
        .expect("signature from B's enrolled second device");
    let certificate = other.certificate.decode().unwrap().statement;
    assert_eq!(certificate.principal, b.principal);
    let own = daemon.public_bootstrap().identity.certificate.statement;
    assert_ne!(certificate.device, own.device);
    assert_ne!(certificate.device_key, own.device_key);
    let decision = signed.verify(&certificate.device_key).unwrap();
    assert_eq!(decision.proposal, proposal);
    assert_eq!(decision.channel, rtk_proto::CeremonyChannel::SeparateDevice);
    assert_eq!(shown["device"], serde_json::json!(certificate.device));
    assert!(org_daemons::text(&shown["rendered"]).contains(&request.to_string()));
    let reply = daemon.call::<ops::Confirm>(&input).await;
    assert_eq!(
        reply.reply.outcome(),
        Some(&Outcome::DurablyQueued),
        "{reply:?}"
    );
    until("the confirmed gap resolution is applied", || async {
        pending(b, request).await.is_none()
    })
    .await;
    gap.attempt
}

// Each device counts the generations of its own installation. Equal counts are the control.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn continuation_generations_equal() {
    Box::pin(continued_by_another_device(1, 1, false)).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn continuation_generations_first_ahead() {
    Box::pin(continued_by_another_device(2, 1, false)).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn continuation_generations_replacement_ahead() {
    Box::pin(continued_by_another_device(1, 2, false)).await;
}

/// §16.5. Removing the extension on A ends what A may send, and nothing on B. A says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_names_the_open_call_that_another_device_then_finishes() {
    Box::pin(continued_by_another_device(1, 1, true)).await;
}

/// §10.4, §16.4. A's only send did not act. A never returns, or only to remove the extension. B holds the module, the saved call
/// and an unexpired grant, and nobody invokes anything on B.
async fn continued_by_another_device(first: u32, replacement: u32, removed: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let journals = storage::Journals::start(&env).await;
    let (mut agents, _broker, remote) =
        provisioned::journal_team(&env, false, &|path| journals.configure(path)).await;
    let address: SocketAddr = remote
        .strip_prefix("wss://")
        .unwrap()
        .strip_suffix("/v1/ws")
        .unwrap()
        .parse()
        .unwrap();
    let keyed = ExternalFake::start(
        &env.ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 86400),
        },
    )
    .await;
    let plain = ExternalFake::start(&env.ca, ExternalMode::NonConforming).await;
    let origins = [
        origin_of(&keyed.effect_url()),
        origin_of(&plain.effect_url()),
    ];
    let module = operations(&keyed, &plain, &origins, E3Stance::AtMostOnce);
    for agent in &mut agents {
        provision_with_network(
            agent.state.path(),
            vec![module.clone()],
            unhurried(),
            rtkd_core::extension::NetworkProvision {
                ca: vec![env.ca.cert_der().to_vec()],
                internal: origins
                    .iter()
                    .map(|s| (s.clone(), vec![address.ip()]))
                    .collect(),
            },
        );
        agent.restart().await;
    }
    let b = agents.pop().unwrap();
    let a = agents.pop().unwrap();
    let b_id = attach(&b, &remote).await;
    let a_id = attach(&a, &remote).await;
    let space = join::space(&b, rtk_types::Confidentiality::Sealed, vec![]).await;
    join::admit(&b, &a, space).await;
    let thread = main_thread(&b, space).await;
    let mut b = Endpoint {
        daemon: b,
        space,
        thread,
        principal: b_id.principal,
    };
    let mut a = Endpoint {
        daemon: a,
        space,
        thread,
        principal: a_id.principal,
    };
    for principal in [b.principal, a.principal] {
        completed(
            b.daemon
                .call::<ops::ExtAuthorize>(&ExtensionAuthorizeRequest {
                    space,
                    principal,
                    rights: [
                        "test:run",
                        "ext:install",
                        "ext:grant:network",
                        "ext:grant:output",
                    ]
                    .into_iter()
                    .map(|right| right.parse().unwrap())
                    .collect(),
                })
                .await,
        );
    }
    for i in 0..replacement {
        if i > 0 {
            b.daemon.restart().await;
            attach(&b.daemon, &remote).await;
        }
        let held = b.install_namespace("test.net").await.generation;
        assert_eq!(held.0, u64::from(i + 1));
    }
    let request = b
        .submit_to(KEYED, 10, serde_json::json!({"order": ARGUMENT}))
        .await;
    a.daemon.restart_with_failpoints("executor.pb3=crash").await;
    attach(&a.daemon, &remote).await;
    // `prepare` installs once more, and its grants name that generation.
    for _ in 1..first {
        a.install_namespace("test.net").await;
        a.daemon.restart_with_failpoints("executor.pb3=crash").await;
        attach(&a.daemon, &remote).await;
    }
    let (grants, generation) = prepare(&a, &b, request, KEYED, &origins[0]).await;
    assert_eq!(generation, Generation(u64::from(first)));
    claim(&a, &b, request, 1).await;
    // The claim is a progress message. Closing the request burns that
    // message normally. The saved call will have a later sequence number.
    let newest = async || {
        let seq = env
            .query_count(
                common::Db::Primary,
                "SELECT MAX(seq) FROM space_log WHERE space_id = $1",
                &[common::SqlParam::Bytes(space.as_bytes().to_vec())],
            )
            .await;
        u64::try_from(seq).unwrap()
    };
    let progress = newest().await;
    keyed.queue(rtk_testkit::Disposition::FailBefore(503));
    keyed.set_lookup_outage(removed);
    crash(&mut a, request, grants, 3).await;
    let saved = newest().await;
    if removed {
        a.daemon.restart().await;
        attach(&a.daemon, &remote).await;
        let args = serde_json::json!({"space": space, "namespace": "test.net"}).to_string();
        let (status, answer) = a
            .daemon
            .cli(&["ext", "remove", "--args", &args], None)
            .await;
        assert!(status.success(), "{answer}");
        let result = &answer["reply"]["result"];
        assert_eq!(
            result["open_effects"],
            serde_json::json!([request]),
            "{answer}"
        );
        let warning = result["warning"].as_str().expect("a warning");
        assert!(warning.contains("Another device"), "{warning}");
        keyed.set_lookup_outage(false);
    }
    assert_eq!(
        (keyed.counts().requests, keyed.counts().performed),
        (1, 0),
        "A sent once and nothing happened"
    );
    let mut waited = 0;
    while keyed.counts().performed == 0 && waited < 100 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        waited += 1;
    }
    let history = keyed.requests();
    eprintln!("after {waited} s the provider saw {history:?}");
    assert!(keyed.counts().lookups > 0, "B never asked: {history:?}");
    assert_eq!(
        keyed.counts().performed,
        1,
        "B asked and did not send: {history:?}"
    );
    check_result(&b, request, 1, false).await;
    let trace = explain(&b, ExplainTarget::Request(request)).await;
    let mut executors: Vec<_> = trace
        .attempts
        .iter()
        .map(|attempt| attempt.record.decode().unwrap())
        .map(|attempt| (attempt.claim_generation, attempt.executor))
        .collect();
    executors.sort();
    assert_eq!(
        executors,
        [(Generation(1), a_id.device), (Generation(2), b_id.device)]
    );
    until(
        "the claim's progress message has a deletion receipt",
        || async { journals.deleted_sequences(space).contains(&progress) },
    )
    .await;
    // Where A is still there to acknowledge it, the claim of B burns too. It came after the saved call.
    let mut deleted = journals.deleted_sequences(space);
    deleted.retain(|seq| !removed || *seq <= saved);
    assert_eq!(
        deleted,
        [progress],
        "only progress requires a deletion claim"
    );
}

/// §10.2. The daemon lost the answer before it could post any details. The
/// reconciler confirms performance, then the provider cannot show the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_eighth_unanswered_lookup_closes_a_known_success() {
    let mut k = Keyed::start(KEEPS_KEYS, None, Budgets::default()).await;
    k.fake.set_lookup_outage(true);
    let request = k.interrupt("executor.pb3=error").await;
    assert_eq!(k.fake.counts().performed, 1);
    k.wait_for_unavailable_lookup().await;
    assert!(reconcile(&k.e, request, true, false).await.is_none());
    drop(k.e.daemon.process.take());
    let before = k.fake.counts().lookups;
    k.e.daemon
        .restart_with_failpoints("reconciler.wait=error")
        .await;
    assert_eq!(up(&k.e.daemon).await.solo.space, k.e.space);
    check_result(&k.e, request, 0, true).await;
    let counts = k.fake.counts();
    assert_eq!(
        (counts.requests, counts.performed, counts.lookups - before),
        (1, 1, 8)
    );
}

#[path = "live_voice.rs"]
mod live_voice;

/// §21.2. The module changes on one of the two devices carrying a real media call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_swap_preserves_a_live_two_way_call() {
    let media = support::binary("rtk-calls", "rtk-calls-media").await;
    support::binary("rtk-calls", "rtk-forwarder").await;
    let config = format!(
        "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory={:?}\n",
        media.parent().unwrap()
    );
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (mut agents, _broker, remote) = provisioned::team(&env, &[&config, &config]).await;
    let mut daemon = agents.pop().unwrap();
    let mut peer = agents.pop().unwrap();
    let old = echo_variant(None, 0, b'1');
    let new = echo_variant(None, 0, b'2');
    approve_destinations(peer.state.path(), &[old.clone(), new.clone()]);
    peer.restart().await;
    provision(daemon.state.path(), vec![old, new.clone()], unhurried());
    daemon.restart().await;
    let me = attach(&daemon, &remote).await;
    let other = attach(&peer, &remote).await;
    let space = join::space(
        &daemon,
        rtk_types::Confidentiality::Sealed,
        vec!["call.sframe".parse().unwrap()],
    )
    .await;
    join::admit(&daemon, &peer, space).await;
    let thread = main_thread(&daemon, space).await;
    let e = Endpoint {
        daemon,
        space,
        thread,
        principal: me.principal,
    };
    e.authorize(&[
        "test:run",
        "ext:install",
        "ext:grant:plaintext",
        "ext:grant:output",
        "ext:grant:state",
    ])
    .await;
    let first = e.install().await;
    let next = Generation(first.generation.0 + 1);
    let grants = e.generation_grants(&first, next, 20).await;
    let role = e
        .daemon
        .call::<ops::RoleCreate>(&RoleWriteRequest {
            space,
            role: "callers".into(),
            if_generation: Generation(0),
            rights: vec!["call:start".parse().unwrap(), "call:join".parse().unwrap()],
            constraints: vec![],
            holders: vec![me.principal, other.principal],
            parents: vec![],
            expires: None,
            reason: "talk while updating".into(),
            stop: vec![],
        })
        .await;
    assert_eq!(role.reply.outcome(), Some(&Outcome::DurablyQueued));
    for endpoint in [&e.daemon, &peer] {
        until("the call role is sequenced", || async {
            completed(
                endpoint
                    .call::<ops::AuthorityGet>(&AuthorityRequest {
                        space,
                        principal: other.principal,
                        operation: Some("call:join".into()),
                        thread: None,
                    })
                    .await,
            )
            .decision
            .is_some_and(|d| d.allowed)
        })
        .await;
    }
    let start = completed(
        e.daemon
            .call::<ops::CallStart>(&CallStartRequest {
                space,
                thread,
                hidden_speaking: Some(true),
                wake: Default::default(),
                wake_targets: vec![],
            })
            .await,
    );
    let call = CallRequest {
        announcement: start.call.announcement,
    };
    completed(e.daemon.call::<ops::CallJoin>(&call).await);
    until("peer sees the announced call", || async {
        !completed(
            peer.call::<ops::CallList>(&PageRequest {
                space: Some(space),
                ..Default::default()
            })
            .await,
        )
        .items
        .is_empty()
    })
    .await;
    completed(peer.call::<ops::CallJoin>(&call).await);
    live_voice::heard(&peer, other.device, &e.daemon, &call).await;
    let (swap, ()) = tokio::join!(
        e.swap(&new, grants),
        live_voice::heard(&e.daemon, me.device, &peer, &call)
    );
    let swap = completed(swap);
    assert!(!swap.rolled_back);
    assert_eq!(swap.generation, next);
    for endpoint in [&e.daemon, &peer] {
        let status = completed(endpoint.call::<ops::CallMediaStatus>(&call).await);
        assert!(status.connected);
        assert_eq!(status.call.participants.len(), 2);
        completed(endpoint.call::<ops::CallAudioRead>(&call).await);
    }
    live_voice::heard(&e.daemon, me.device, &peer, &call).await;
    live_voice::heard(&peer, other.device, &e.daemon, &call).await;
    completed(e.daemon.call::<ops::CallEnd>(&call).await);
}
