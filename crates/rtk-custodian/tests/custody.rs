//! Custody without any adapter: the ingest socket and creation paths, the secret message shape,
//! S1 carry, imports from another device, key backup, the conformance statement, veiled-use
//! availability, and fencing between two custodians on one database.
mod common;

use common::*;
use rtk_crypto::rand_core::OsRng;
use rtk_custodian::keys::BACKUP_DECLARATION;
use rtk_custodian::protocol::{
    DeviceActivation, GateAnswer, GateCall, GenerateSpec, IngestAnswer, IngestCall,
};
use rtk_custodian::serve::{CreatorTokens, ServeConfig};
use rtk_custodian::{Custodian, PolicyBundle, TCellStatus};
use rtk_ipc::TokenRegistry;
use rtk_proto::{IngestOrigin, UseEffect};
use rtk_secrets::policy::{ContainedForm, Reveal, UseClause, UseForm};
use rtk_types::{CustodianClass, DurationMs, EffectClass, MraClass, Outcome, SecretKind, UseClass};

use zeroize::Zeroizing;

fn token_clause(destination: rtk_secrets::policy::Destination) -> UseClause {
    bound(
        "acme-http",
        "create_order",
        "acme",
        destination,
        MraClass::Mra3,
        EffectClass::E3,
    )
}

#[tokio::test]
async fn owner_ceiling_survives_activation_delivery_and_restart_and_never_rises() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let value = bearer();
    let mut first = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![token_clause(api())],
        None,
        env.now(),
    );
    first.q_l = Some(16);
    import(&custodian, &creator, &first, &value, env.now()).await;
    assert_eq!(custodian.explain(first.handle).await.unwrap().cap, 16);

    // Registering the same value under a new handle must keep and narrow its lineage,
    // including the cap already committed by the first import.
    let mut second = first.clone();
    second.handle = rtk_types::SecretHandleId::from_bytes(random16());
    second.q_l = Some(8);
    import(&custodian, &creator, &second, &value, env.now()).await;
    assert_eq!(custodian.explain(first.handle).await.unwrap().cap, 8);
    assert_eq!(custodian.explain(second.handle).await.unwrap().cap, 8);

    let mut wider = first.clone();
    wider.handle = rtk_types::SecretHandleId::from_bytes(random16());
    let request = creator.request(&wider, IngestOrigin::Import, key, value.len(), env.now());
    assert_eq!(
        custodian
            .put(&creator.context(), request, Zeroizing::new(value.clone()))
            .await,
        IngestAnswer::Refused(Outcome::BoundViolated {
            parameter: rtk_types::Param::QL
        })
    );
    assert_eq!(custodian.explain(first.handle).await.unwrap().cap, 8);
    drop(custodian);
    let reopened = env.open().await;
    assert_eq!(reopened.explain(first.handle).await.unwrap().cap, 8);
    assert_eq!(reopened.explain(second.handle).await.unwrap().cap, 8);

    // A declaration never rehabilitates low-entropy material beyond H - M.
    let mut low = first;
    low.handle = rtk_types::SecretHandleId::from_bytes(random16());
    low.lineage = rtk_types::LineageId::from_bytes(random16());
    let low_value = Zeroizing::new(vec![b'a'; 32]);
    let request = creator.request(&low, IngestOrigin::Import, key, low_value.len(), env.now());
    assert_eq!(
        reopened.put(&creator.context(), request, low_value).await,
        IngestAnswer::Refused(Outcome::BoundViolated {
            parameter: rtk_types::Param::QL
        })
    );
}

fn api() -> rtk_secrets::policy::Destination {
    rtk_secrets::policy::Destination::Origin {
        origin: "https://api.acme.test".into(),
        identity_pin: [3; 32],
    }
}

/// A value that looks like an issuer-minted bearer key: a public prefix and 32 hex digits.
fn bearer() -> Vec<u8> {
    let mut value = b"acme_".to_vec();
    value.extend(data_encoding::HEXLOWER.encode(&random16()).bytes());
    value
}

struct Sockets {
    ingest: std::path::PathBuf,
    gate: std::path::PathBuf,
    ingest_token: rtk_ipc::ClientToken,
    ingest_tokens: TokenRegistry,
    gate_token: rtk_ipc::ClientToken,
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<rtk_custodian::Result<()>>,
}

async fn serve(env: &Env, custodian: Custodian, creator: &Creator) -> Sockets {
    let uid = rtk_ipc::current_user_id();
    let ingest_tokens = TokenRegistry::new();
    let gate_tokens = TokenRegistry::new();
    let ingest_token = ingest_tokens.mint(&mut OsRng).unwrap();
    let gate_token = gate_tokens.mint(&mut OsRng).unwrap();
    let creators = CreatorTokens::default();
    creators.bind(ingest_token.id(), creator.principal);
    let sockets = env.dir.path().join("run");
    let config = ServeConfig {
        ingest_socket: sockets.join("ingest.sock"),
        use_socket: sockets.join("use.sock"),
        ingest_uid: uid,
        ingest_tokens: ingest_tokens.clone(),
        gate_uid: uid,
        gate_tokens,
        creators,
    };
    let (ingest, gate) = (config.ingest_socket.clone(), config.use_socket.clone());
    let (shutdown, stop) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(rtk_custodian::serve::serve(custodian, config, async move {
        let _ = stop.await;
    }));
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for (path, token) in [(&ingest, &ingest_token), (&gate, &gate_token)] {
            while rtk_ipc::connect_local(path, token).await.is_err() {
                assert!(!task.is_finished(), "custodian exited before readiness");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    })
    .await
    .expect("both custodian listeners authenticate");
    Sockets {
        ingest,
        gate,
        ingest_token,
        ingest_tokens,
        gate_token,
        shutdown,
        task,
    }
}

/// SEC-7.11-INGEST-IMPORT, SEC-7.11-HANDLE, SEC-22.8-TYPED-SECRETS, APX-F-SECRET-CREATE.
#[tokio::test]
async fn put_streams_the_value_to_the_ingest_socket_and_the_message_carries_only_envelopes() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let sockets = serve(&env, custodian.clone(), &creator).await;
    let value = bearer();
    let policy = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![token_clause(api())],
        Some(10),
        env.now(),
    );
    // A value larger than one frame streams in chunks; here one chunk, sent after the metadata.
    let request = creator.request(&policy, IngestOrigin::Import, key, value.len(), env.now());
    let answer = rtk_custodian::serve::put_secret(
        &sockets.ingest,
        &sockets.ingest_token,
        creator.context(),
        request.clone(),
        Zeroizing::new(value.clone()),
    )
    .await
    .unwrap();
    let IngestAnswer::PendingActivation { exposure } = answer else {
        panic!("an import is pending activation: {answer:?}");
    };
    assert!(exposure.iter().any(|e| e.contains("standard input")));
    assert!(exposure.iter().any(|e| e.contains("the rtk process")));

    // The ingest token is bound to its creator: a call naming another principal is refused.
    let mut other = creator.context();
    other.principal = principal(7);
    let refused = rtk_custodian::serve::put_secret(
        &sockets.ingest,
        &sockets.ingest_token,
        other,
        request.clone(),
        Zeroizing::new(value.clone()),
    )
    .await
    .unwrap();
    assert_eq!(refused, IngestAnswer::Refused(Outcome::PolicyDenied));

    // The separate activation ceremony makes the import usable and yields the message.
    let device = device_key();
    let answer = rtk_custodian::serve::ingest(
        &sockets.ingest,
        &sockets.ingest_token,
        IngestCall::Activate {
            creator: creator.context(),
            handle: policy.handle,
            confirmation: creator.confirm(&device, policy.handle, policy.generation, env.now()),
            device_key: device.verifying_key(),
            grants: Vec::new(),
        },
    )
    .await
    .unwrap();
    let payload = sealed(answer);
    // The published handle and the held one say the same of the value's past and its uses.
    let declared = |handle: &rtk_types::SecretHandle| {
        for told in [
            "the value was exposed to the importing path before sealing",
            rtk_secrets::labels::carry_assurance(rtk_secrets::custody::CarryMode::S2Bound, false),
        ] {
            assert!(
                handle.labels().iter().any(|label| label == told),
                "{told}: {:?}",
                handle.labels()
            );
        }
        assert!(
            handle
                .labels()
                .iter()
                .any(|l| l == "kind: creator-declared"),
            "{:?}",
            handle.labels()
        );
    };
    declared(&payload.handle);
    assert_eq!(payload.envelopes.len(), 1);
    assert_eq!(payload.envelopes[0].custodian_key, key);
    let encoded = rtk_codec::to_vec(&payload).unwrap();
    assert!(
        !encoded.windows(value.len()).any(|w| w == value.as_slice()),
        "the secret message must carry only the sealed envelope"
    );
    assert_eq!(
        PolicyBundle::decode(&payload.policy).unwrap().policy,
        policy
    );

    // The gate hands the message to the custodian; the handle shows no value.
    let answer = rtk_custodian::serve::gate(
        &sockets.gate,
        &sockets.gate_token,
        &GateCall::Accept {
            payload,
            facts: creator.facts(IngestOrigin::Import),
        },
    )
    .await
    .unwrap();
    let GateAnswer::Accepted(handle) = answer else {
        panic!("accepted: {answer:?}");
    };
    assert_eq!(handle.id(), policy.handle);
    declared(&handle);
    assert!(
        handle
            .labels()
            .iter()
            .any(|l| l.starts_with("creation path import; importer")
                && l.ends_with("opacity not claimed toward the importer")),
        "{:?}",
        handle.labels()
    );
    let GateAnswer::Explained(explanation) = rtk_custodian::serve::gate(
        &sockets.gate,
        &sockets.gate_token,
        &GateCall::Explain {
            handle: policy.handle,
        },
    )
    .await
    .unwrap() else {
        panic!("explained");
    };
    let encoded = rtk_codec::to_vec(&explanation).unwrap();
    assert!(!encoded.windows(value.len()).any(|w| w == value.as_slice()));

    // A revoked ingest token cannot connect.
    sockets.ingest_tokens.revoke(sockets.ingest_token.id());
    assert!(
        rtk_custodian::serve::put_secret(
            &sockets.ingest,
            &sockets.ingest_token,
            creator.context(),
            request,
            Zeroizing::new(value),
        )
        .await
        .is_err()
    );
    let _ = sockets.shutdown.send(());
    sockets.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn slow_upload_and_idle_gate_release_connections_and_do_not_reuse_a_revoked_grant() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let sockets = serve(&env, custodian, &creator).await;
    let policy = policy_for_token(&creator, key, env.now());
    let call = IngestCall::Put {
        creator: creator.context(),
        request: creator.request(&policy, IngestOrigin::Import, key, 4, env.now()),
    };
    let bytes = rtk_codec::to_vec(&call).unwrap();
    let mut idle = rtk_ipc::connect_local(&sockets.gate, &sockets.gate_token)
        .await
        .unwrap();
    let mut slow = rtk_ipc::connect_local(&sockets.ingest, &sockets.ingest_token)
        .await
        .unwrap();
    slow.send(&bytes).await.unwrap();
    slow.send(b"aa").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    tokio::time::resume();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        assert!(idle.recv().await.is_err());
        let answer: IngestAnswer = rtk_codec::from_slice(&slow.recv().await.unwrap()).unwrap();
        assert_eq!(answer, IngestAnswer::Refused(Outcome::TimedOut));
        assert!(slow.recv().await.is_err());
    })
    .await
    .unwrap();
    let mut upload = rtk_ipc::connect_local(&sockets.ingest, &sockets.ingest_token)
        .await
        .unwrap();
    upload.send(&bytes).await.unwrap();
    upload.send(b"aa").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    sockets.ingest_tokens.revoke(sockets.ingest_token.id());
    upload.send(b"bb").await.unwrap();
    let answer: IngestAnswer = rtk_codec::from_slice(&upload.recv().await.unwrap()).unwrap();
    assert_eq!(answer, IngestAnswer::Refused(Outcome::PolicyDenied));
    let _ = sockets.shutdown.send(());
    sockets.task.await.unwrap().unwrap();
}

/// SEC-7.11-INGEST-IMPORT: an empty or oversized value is refused before any value frame is
/// read, and the connection closes.
#[tokio::test]
async fn the_ingest_socket_refuses_values_outside_its_bounds() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let sockets = serve(&env, custodian, &creator).await;
    let policy = policy_for_token(&creator, key, env.now());
    for len in [0, rtk_custodian::serve::MAX_VALUE_BYTES + 1] {
        let mut request = creator.request(&policy, IngestOrigin::Import, key, 0, env.now());
        request.value_len = len;
        let mut stream = rtk_ipc::connect_local(&sockets.ingest, &sockets.ingest_token)
            .await
            .unwrap();
        let call = IngestCall::Put {
            creator: creator.context(),
            request,
        };
        stream
            .send(&rtk_codec::to_vec(&call).unwrap())
            .await
            .unwrap();
        let answer: IngestAnswer = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap();
        assert_eq!(answer, IngestAnswer::Refused(Outcome::Malformed));
        assert!(stream.recv().await.is_err(), "the connection is closed");
    }
    // The client helpers never send a value outside `put_secret`, nor one of the wrong length.
    let request = creator.request(&policy, IngestOrigin::Import, key, 4, env.now());
    assert!(
        rtk_custodian::serve::put_secret(
            &sockets.ingest,
            &sockets.ingest_token,
            creator.context(),
            request.clone(),
            Zeroizing::new(vec![1; 5]),
        )
        .await
        .is_err()
    );
    assert!(
        rtk_custodian::serve::ingest(
            &sockets.ingest,
            &sockets.ingest_token,
            IngestCall::Put {
                creator: creator.context(),
                request,
            },
        )
        .await
        .is_err()
    );
    let _ = sockets.shutdown.send(());
}

/// SEC-7.11-CREATE-GEN-EXCH (generate), APX-F-SECRET-CREATE.
#[tokio::test]
async fn generate_creates_the_key_inside_the_custodian_and_exports_only_the_public_part() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let mut policy = policy(
        &creator,
        key,
        SecretKind::SigningKey,
        vec![bound(
            "jwt",
            "sign_jwt",
            "jwt",
            executable(),
            MraClass::Mra1,
            EffectClass::E1,
        )],
        None,
        env.now(),
    );
    policy.acknowledgments.same_host_custody = true;
    let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    let answer = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await;
    let IngestAnswer::Sealed {
        payload,
        exposure,
        public,
        ..
    } = answer
    else {
        panic!("generated: {answer:?}");
    };
    let public = public.expect("the public key leaves the custodian");
    assert_eq!(public.len(), 32);
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&public.try_into().unwrap()).is_ok());
    assert_eq!(
        exposure,
        vec!["nothing outside the custodian: the value was generated inside it".to_owned()]
    );
    let handle = custodian
        .accept(payload, creator.facts(IngestOrigin::Generate))
        .await
        .unwrap();
    assert!(
        handle
            .labels()
            .iter()
            .any(|l| l.starts_with("creation path generate;")),
        "{:?}",
        handle.labels()
    );

    // A generated token must be 16 to 64 random bytes.
    let other = policy_for_token(&creator, key, env.now());
    let request = creator.request(&other, IngestOrigin::Generate, key, 0, env.now());
    assert_eq!(
        custodian
            .generate(
                &creator.context(),
                request,
                GenerateSpec::Token { bytes: 8 }
            )
            .await,
        IngestAnswer::Refused(Outcome::Malformed)
    );
    // A creation path that does not match the request's origin is refused.
    let request = creator.request(&other, IngestOrigin::Import, key, 0, env.now());
    assert_eq!(
        custodian
            .generate(&creator.context(), request, GenerateSpec::MacKey)
            .await,
        IngestAnswer::Refused(Outcome::PolicyDenied)
    );
}

fn policy_for_token(
    creator: &Creator,
    key: rtk_crypto::X25519Public,
    now: rtk_types::Timestamp,
) -> rtk_secrets::policy::UsePolicy {
    policy(
        creator,
        key,
        SecretKind::Token,
        vec![token_clause(api())],
        Some(5),
        now,
    )
}

/// §7.11, §21.1: lifetime history can exceed one frame. Each
/// authenticated reply still fits, including replies about another handle.
#[tokio::test]
async fn long_history_pages_over_the_real_gate() {
    use rtk_custodian::serve::gate;
    let env = Env::new();
    let service = env.open().await;
    let creator = Creator::new(1);
    let key = service.identity().custodian_key;
    let first = policy_for_token(&creator, key, env.now());
    let other = policy_for_token(&creator, key, env.now());
    for policy in [&first, &other] {
        import(&service, &creator, policy, &bearer(), env.now()).await;
    }
    let cell = Cell::register(&service, env.now()).await;
    let mut call = cell.call(
        &creator,
        &first,
        &first.uses[0].name,
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    call.facts.authority_allowed = false;
    let mut total = 0;
    let mut expected = Vec::new();
    while total <= rtk_ipc::MAX_FRAME_SIZE {
        let ledger = service.use_secret(call.clone()).await.ledger.unwrap();
        total += rtk_codec::to_vec(&ledger).unwrap().len();
        expected.push(ledger.statement.seq);
    }
    drop(service);
    let sockets = serve(&env, env.open().await, &creator).await;
    for handle in [first.handle, other.handle] {
        let GateAnswer::Explained(summary) = gate(
            &sockets.gate,
            &sockets.gate_token,
            &GateCall::Explain { handle },
        )
        .await
        .unwrap() else {
            panic!("metadata")
        };
        assert_eq!(summary.handle.id(), handle);
        assert!(summary.ledger.is_empty());
    }
    let GateAnswer::Explained(page) = gate(
        &sockets.gate,
        &sockets.gate_token,
        &GateCall::ExplainPage {
            handle: first.handle,
            after: 0,
        },
    )
    .await
    .unwrap() else {
        panic!("history")
    };
    assert_eq!(page.ledger_next, Some(expected[page.ledger.len()]));
    let mut actual = Vec::new();
    let mut after = 0;
    let mut pages = 0;
    loop {
        let GateAnswer::Ledger(entries) = gate(
            &sockets.gate,
            &sockets.gate_token,
            &GateCall::Ledger {
                handle: first.handle,
                after,
            },
        )
        .await
        .unwrap() else {
            panic!("page")
        };
        if entries.is_empty() {
            break;
        }
        pages += 1;
        assert!(entries[0].statement.seq >= after);
        for entry in entries {
            assert_eq!(entry.statement.handle, first.handle);
            actual.push(entry.statement.seq);
            after = entry.statement.seq + 1;
        }
    }
    assert!(pages > 1);
    assert_eq!(actual, expected);
    sockets.shutdown.send(()).unwrap();
    sockets.task.await.unwrap().unwrap();
}

/// Cancel only the caller, while the single blocking worker is waiting
/// for SQLite's writer. The next operation sees the committed head.
#[test]
fn cancelled_import_publishes_before_another_handle_writes() {
    use std::time::Duration;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let env = Env::new();
            let custodian = env.open().await;
            let creator = Creator::new(1);
            let key = custodian.identity().custodian_key;
            let first = policy_for_token(&creator, key, env.now());
            let second = policy_for_token(&creator, key, env.now());
            let writer = rusqlite::Connection::open(env.db()).unwrap();
            writer.execute_batch("BEGIN IMMEDIATE").unwrap();
            let value = Zeroizing::new(bearer());
            let request =
                creator.request(&first, IngestOrigin::Import, key, value.len(), env.now());
            let service = custodian.clone();
            let context = creator.context();
            let upload = tokio::spawn(async move { service.put(&context, request, value).await });
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    tokio::task::yield_now().await;
                    if futures::poll!(Box::pin(custodian.halted())).is_pending() {
                        break;
                    }
                    assert!(!upload.is_finished());
                }
            })
            .await
            .expect("import acquired the commit lock");
            tokio::task::yield_now().await;
            let mut behind = tokio::task::spawn_blocking(|| ());
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut behind)
                    .await
                    .is_err()
            );
            upload.abort();
            assert!(upload.await.unwrap_err().is_cancelled());
            writer.execute_batch("ROLLBACK").unwrap();
            behind.await.unwrap();
            import(&custodian, &creator, &second, &bearer(), env.now()).await;
            assert!(custodian.halted().await.is_none());
            assert_eq!(
                custodian
                    .explain(second.handle)
                    .await
                    .unwrap()
                    .handle
                    .budget_remaining(),
                Some(5)
            );
            let device = device_key();
            let confirmation = creator.confirm(&device, first.handle, first.generation, env.now());
            assert!(matches!(
                custodian
                    .activate(
                        &creator.context(),
                        first.handle,
                        &confirmation,
                        &device.verifying_key(),
                        &[]
                    )
                    .await,
                IngestAnswer::Sealed { .. }
            ));
        });
}

/// §7.11, S3: a secret whose value may be shown says so on its handle, where it is given and where
/// it is held, in the words of the PRD. One that is never shown makes no such statement.
#[tokio::test]
async fn a_handle_that_may_be_read_says_that_nothing_controls_its_reading() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    for reveal in [Reveal::Never, Reveal::Controller, Reveal::HumanRecipient] {
        let key = custodian.identity().custodian_key;
        let mut policy = policy_for_token(&creator, key, env.now());
        policy.reveal = reveal;
        let payload = import_payload(&custodian, &creator, &policy, &bearer(), env.now()).await;
        let given = payload.handle.clone();
        custodian
            .accept(payload, creator.facts(IngestOrigin::Import))
            .await
            .unwrap();
        let held = custodian.explain(policy.handle).await.unwrap().handle;
        for handle in [&given, &held] {
            let told = handle.labels().iter().filter(|label| {
                label.ends_with(
                    "readable (S3): Advisory, no bound. \"Directed not to read it\" is an instruction, not a control.",
                )
            });
            assert_eq!(
                told.count(),
                usize::from(reveal != Reveal::Never),
                "{:?}",
                handle.labels()
            );
        }
    }
}

/// SEC-7.11-REGISTER: the same value stored again joins the lineage it has (CI-3′), whatever its new
/// policy proposes and however it arrives, and every handle of it is usable on that one budget.
#[tokio::test]
async fn the_same_value_imported_twice_joins_one_lineage() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let value = bearer();
    let first = policy_for_token(&creator, key, env.now());
    import(&custodian, &creator, &first, &value, env.now()).await;
    let cap = custodian.explain(first.handle).await.unwrap().cap;

    // Every import gets the same uniform acknowledgment, whatever the register holds: `import`
    // asserts it. The lower of the two signed ceilings then holds for both.
    let mut second = policy_for_token(&creator, key, env.now());
    assert_ne!(second.lineage, first.lineage);
    second.q_l = Some(cap - 8);
    let handle = import(&custodian, &creator, &second, &value, env.now()).await;
    assert_eq!(handle.id(), second.handle);
    let shared = async |handle| {
        let panel = custodian.explain(handle).await.unwrap();
        (panel.cap, panel.remaining_bits)
    };
    assert_eq!(shared(first.handle).await, shared(second.handle).await);
    assert_eq!(shared(first.handle).await.0, cap - 8);
    assert!(shared(first.handle).await.1 > 0.0, "it is not used up");

    // Nor does it matter that it comes from another device, or that its policy allows more.
    let device_env = Env::new();
    let elsewhere = device_env.open().await;
    elsewhere.vouch_for_recipients();
    let mut third = policy_for_token(&creator, key, env.now());
    third.q_l = Some(cap);
    let origin = IngestOrigin::ImportFromDevice;
    let request = creator.request(&third, origin, key, value.len(), env.now());
    let answer = elsewhere
        .put(&creator.context(), request, Zeroizing::new(value.clone()))
        .await;
    assert!(matches!(answer, IngestAnswer::PendingActivation { .. }));
    let device = device_key();
    let confirmation = creator.confirm(&device, third.handle, third.generation, env.now());
    let answer = elsewhere
        .activate(
            &creator.context(),
            third.handle,
            &confirmation,
            &device.verifying_key(),
            &[],
        )
        .await;
    let mut facts = creator.facts(origin);
    facts.activation = Some(DeviceActivation {
        confirmation,
        device_key: device.verifying_key(),
    });
    let payload = sealed(answer);
    custodian
        .accept(payload.clone(), facts.clone())
        .await
        .unwrap();
    // Delivered again, it changes nothing.
    custodian.accept(payload, facts).await.unwrap();
    assert_eq!(shared(third.handle).await, shared(first.handle).await);
    assert_eq!(shared(third.handle).await.0, cap - 8);

    // The end of one handle leaves the others.
    custodian.revoke(first.handle).await.unwrap();
    assert!(shared(second.handle).await.1 > 0.0);

    // A custody backup holds each of them, in whatever order they come back.
    let code = rtk_crypto::X25519Secret::generate(&mut OsRng);
    let mut uncounted = [second.clone(), third.clone()];
    for policy in &mut uncounted {
        policy.handle = rtk_types::SecretHandleId::from_bytes(random16());
        policy.lineage = rtk_types::LineageId::from_bytes(random16());
        policy.budget.mode = rtk_secrets::budget::BudgetMode::None;
        policy.budget.count = None;
        policy.budget.slices.clear();
        import(&custodian, &creator, policy, &value, env.now()).await;
    }
    let standing = uncounted
        .iter()
        .map(|policy| {
            (
                policy.recipients[0].principal,
                policy.handle,
                policy.generation,
            )
        })
        .collect();
    let (backup, included) = custodian
        .backup_custody(code.public_key(), BACKUP_DECLARATION, &standing)
        .await
        .unwrap();
    assert_eq!(included.included.len(), 2);
    let restored_env = Env::new();
    let seed = rtk_custodian::backup::unwrap_key(&backup, &code).unwrap();
    let restored = rtk_custodian::backup::RestoredCustody::open(
        &backup,
        &seed,
        restored_env.key_store.as_ref(),
        &mut OsRng,
    )
    .unwrap();
    let restored = Custodian::open_restored(restored_env.config(), &restored)
        .await
        .unwrap();
    for policy in &uncounted {
        assert!(restored.explain(policy.handle).await.is_ok());
    }

    // Without the separate ceremony an import never becomes usable.
    let fourth = policy_for_token(&creator, key, env.now());
    let request = creator.request(&fourth, IngestOrigin::Import, key, value.len(), env.now());
    custodian
        .put(&creator.context(), request, Zeroizing::new(bearer()))
        .await;
    let mut in_a_shell = creator.confirm(&device, fourth.handle, fourth.generation, env.now());
    in_a_shell.statement.channel = rtk_proto::CeremonyChannel::SharedShell;
    let forged = rtk_proto::Signed::sign(in_a_shell.statement, &device).unwrap();
    assert_eq!(
        custodian
            .activate(
                &creator.context(),
                fourth.handle,
                &forged,
                &device.verifying_key(),
                &[],
            )
            .await,
        IngestAnswer::Refused(Outcome::CeremonyRequired)
    );
}

/// §7.11 revoke: a secret revoked after its activation but before this custodian first held it
/// is never accepted here, so the envelope its creator's endpoint still carries cannot become
/// usable; a handle this custodian never created cannot be revoked here.
#[tokio::test]
async fn a_secret_revoked_before_it_is_held_is_never_accepted() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let now = env.now();
    let policy = policy_for_token(&creator, key, now);
    let payload = import_payload(&custodian, &creator, &policy, &bearer(), now).await;
    custodian.revoke(policy.handle).await.unwrap();
    assert_eq!(
        custodian
            .accept(payload, creator.facts(IngestOrigin::Import))
            .await
            .unwrap_err()
            .reason,
        "expired, revoked or burned handle"
    );
    assert_eq!(
        custodian
            .revoke(rtk_types::SecretHandleId::from_bytes([7; 16]))
            .await
            .unwrap_err()
            .outcome,
        Outcome::NotFound
    );
}

/// §20.1 "what is shown is what is signed": a pass-through (MRA-4) use is granted at activation,
/// so such a policy activates only with a confirmation over the whole policy and the controller
/// grants, never with the bare activation digest, which covers neither destinations, uses nor
/// lifetime.
#[tokio::test]
async fn a_pass_through_policy_activates_only_with_the_whole_policy_confirmed() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let now = env.now();
    let mut policy = policy_for_token(&creator, key, now);
    policy.uses[0].class = UseClass::Mediated(MraClass::Mra4);
    policy.acknowledgments.reveal_equivalent = true;
    let value = bearer();
    let request = creator.request(&policy, IngestOrigin::Import, key, value.len(), now);
    assert!(matches!(
        custodian
            .put(&creator.context(), request, Zeroizing::new(value))
            .await,
        IngestAnswer::PendingActivation { .. }
    ));
    let device = device_key();
    let bare = creator.confirm(&device, policy.handle, policy.generation, now);
    assert_eq!(
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &bare,
                &device.verifying_key(),
                &[],
            )
            .await,
        IngestAnswer::Refused(Outcome::CeremonyRequired)
    );
    let whole = creator.confirm_with_grants(&device, &policy, &[], now);
    assert!(matches!(
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &whole,
                &device.verifying_key(),
                &[],
            )
            .await,
        IngestAnswer::Sealed { .. }
    ));
}

/// SEC-7.11-S1-CARRY: an S1 envelope sealed to the final custodian is forwarded unchanged; the
/// carrier cannot open it, and the final custodian verifies the creator's policy before
/// accepting. An envelope paired with any other policy does not open.
#[tokio::test]
async fn an_s1_envelope_opens_only_at_the_final_custodian_with_its_policy_intact() {
    let (creator_env, carrier_env, final_env) = (Env::new(), Env::new(), Env::new());
    let creating = creator_env.open().await;
    creating.vouch_for_recipients();
    let carrier = carrier_env.open().await;
    let receiver = final_env.open().await;
    let creator = Creator::new(1);
    let target = receiver.identity().custodian_key;
    let policy = policy_for_token(&creator, target, creator_env.now());
    let value = bearer();
    let request = creator.request(
        &policy,
        IngestOrigin::Import,
        target,
        value.len(),
        creator_env.now(),
    );
    creating
        .put(&creator.context(), request, Zeroizing::new(value))
        .await;
    let device = device_key();
    let confirmation =
        creator.confirm(&device, policy.handle, policy.generation, creator_env.now());
    let payload = sealed(
        creating
            .activate(
                &creator.context(),
                policy.handle,
                &confirmation,
                &device.verifying_key(),
                &[],
            )
            .await,
    );

    let refused = carrier
        .accept(payload.clone(), creator.facts(IngestOrigin::Import))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome, Outcome::DecryptFailed);

    // A carrier that swaps in a wider policy is refused, because the creator signed another one.
    // Nor does the envelope open under a wider policy that the creator did sign.
    let mut bundle = PolicyBundle::decode(&payload.policy).unwrap();
    bundle.policy.budget.count = Some(1000);
    bundle.policy.budget.slices[0].size = 1000;
    let signed = creator.bundle(&bundle.policy, creator_env.now());
    // An address that stands for many hosts is refused before the envelope is opened.
    let mut starred = policy.clone();
    starred.uses[0].destination = rtk_secrets::policy::Destination::Origin {
        origin: "https://*.acme.test".into(),
        identity_pin: [3; 32],
    };
    let starred = creator.bundle(&starred, creator_env.now());
    for (policy, refusal) in [
        (
            bundle.encode().unwrap(),
            Outcome::SecretUseDenied { reason: None },
        ),
        (signed, Outcome::DecryptFailed),
        (starred, Outcome::PolicyDenied),
    ] {
        let mut widened = payload.clone();
        widened.policy = policy;
        assert_eq!(
            receiver
                .accept(widened, creator.facts(IngestOrigin::Import))
                .await
                .unwrap_err()
                .outcome,
            refusal
        );
    }
    // A policy token not signed under the creator's root is refused.
    let impostor = Creator::new(5);
    assert!(
        receiver
            .accept(payload.clone(), impostor.facts(IngestOrigin::Import))
            .await
            .is_err()
    );
    let handle = receiver
        .accept(payload, creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    assert_eq!(handle.id(), policy.handle);
    assert_eq!(handle.budget_remaining(), Some(5));
}

#[tokio::test]
async fn the_giver_is_told_before_staging_a_value_too_weak_for_the_ceiling() {
    let (source, target) = (Env::new(), Env::new());
    let giver = source.open().await;
    giver.vouch_for_recipients();
    let key = target.open().await.identity().custodian_key;
    let creator = Creator::new(1);
    let mut policy = policy_for_token(&creator, key, source.now());
    policy.q_l = Some(16);
    let put = async |value: Vec<u8>| {
        let request = creator.request(
            &policy,
            IngestOrigin::ImportFromDevice,
            key,
            value.len(),
            source.now(),
        );
        giver
            .put(&creator.context(), request, Zeroizing::new(value))
            .await
    };
    assert!(matches!(
        put(vec![b'a'; 32]).await,
        IngestAnswer::Refused(Outcome::BoundViolated {
            parameter: rtk_types::Param::QL
        })
    ));
    assert!(matches!(
        put(bearer()).await,
        IngestAnswer::PendingActivation { .. }
    ));
}

/// SEC-7.11-IMPORT-FROM-DEVICE: a human device seals the value straight to the agent's
/// custodian; that custodian registers it and makes it usable only after the creator's
/// activation ceremony, keeping the creator's lineage.
#[tokio::test]
async fn an_import_from_another_device_needs_the_creator_activation_and_keeps_its_lineage() {
    let (device_env, agent_env) = (Env::new(), Env::new());
    let device_custodian = device_env.open().await;
    device_custodian.vouch_for_recipients();
    let agent = agent_env.open().await;
    let creator = Creator::new(1);
    let target = agent.identity().custodian_key;
    let mut policy = policy_for_token(&creator, target, device_env.now());
    policy.q_l = Some(16);
    let value = bearer();
    let request = creator.request(
        &policy,
        IngestOrigin::ImportFromDevice,
        target,
        value.len(),
        device_env.now(),
    );
    // Nothing leaves the device before its creator confirms it.
    let answer = device_custodian
        .put(&creator.context(), request, Zeroizing::new(value))
        .await;
    assert!(matches!(answer, IngestAnswer::PendingActivation { .. }));
    let confirming = device_key();
    let activate = async |confirmation| {
        device_custodian
            .activate(
                &creator.context(),
                policy.handle,
                &confirmation,
                &confirming.verifying_key(),
                &[],
            )
            .await
    };
    let another = rtk_types::SecretHandleId::from_bytes(random16());
    assert!(matches!(
        activate(creator.confirm(&confirming, another, policy.generation, device_env.now())).await,
        IngestAnswer::Refused(Outcome::CeremonyRequired)
    ));
    let payload = sealed(
        activate(creator.confirm(
            &confirming,
            policy.handle,
            policy.generation,
            device_env.now(),
        ))
        .await,
    );
    assert_eq!(payload.envelopes[0].custodian_key, target);

    let refused = agent
        .accept(
            payload.clone(),
            creator.facts(IngestOrigin::ImportFromDevice),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.outcome, Outcome::CeremonyRequired);
    assert!(agent.explain(policy.handle).await.is_err());
    // Registration survived the missing activation. Reopen before supplying it.
    drop(agent);
    let agent = agent_env.open().await;
    assert_eq!(
        agent
            .accept(
                payload.clone(),
                creator.facts(IngestOrigin::ImportFromDevice)
            )
            .await
            .unwrap_err()
            .outcome,
        Outcome::CeremonyRequired
    );

    let device = device_key();
    let mut facts = creator.facts(IngestOrigin::ImportFromDevice);
    facts.activation = Some(DeviceActivation {
        confirmation: creator.confirm(&device, policy.handle, policy.generation, agent_env.now()),
        device_key: device.verifying_key(),
    });
    let handle = agent.accept(payload, facts).await.unwrap();
    assert_eq!(handle.id(), policy.handle);
    let explanation = agent.explain(policy.handle).await.unwrap();
    assert_eq!(explanation.cap, 16);
    assert_eq!(explanation.remaining_bits, 16.0);
    assert!(
        explanation
            .handle
            .labels()
            .iter()
            .any(|l| l.starts_with("creation path import from another device;")),
        "{:?}",
        explanation.handle.labels()
    );

    // The next generation's value needs the same confirmation, and is registered as well.
    let mut next = policy.clone();
    next.generation = rtk_types::Generation(policy.generation.0 + 1);
    let value = bearer();
    let origin = IngestOrigin::ImportFromDevice;
    let request = creator.request(&next, origin, target, value.len(), device_env.now());
    device_custodian
        .put(&creator.context(), request, Zeroizing::new(value.clone()))
        .await;
    let confirmation = creator.confirm(&device, next.handle, next.generation, device_env.now());
    let answer = device_custodian
        .activate(
            &creator.context(),
            next.handle,
            &confirmation,
            &device.verifying_key(),
            &[],
        )
        .await;
    let payload = sealed(answer);
    let mut facts = creator.facts(origin);
    let refused = agent.accept(payload.clone(), facts.clone()).await;
    assert_eq!(refused.unwrap_err().outcome, Outcome::CeremonyRequired);
    let held = agent.explain(policy.handle).await.unwrap();
    assert_eq!(held.policy.generation, policy.generation);
    facts.activation = Some(DeviceActivation {
        confirmation,
        device_key: device.verifying_key(),
    });
    agent.accept(payload, facts).await.unwrap();
    let held = agent.explain(policy.handle).await.unwrap();
    assert_eq!(held.policy.generation, next.generation);

    // So that value stored here once more joins it: a lower ceiling for one holds for both.
    let mut again = policy_for_token(&creator, target, agent_env.now());
    again.q_l = Some(held.cap - 8);
    import(&agent, &creator, &again, &value, agent_env.now()).await;
    for handle in [policy.handle, again.handle] {
        assert_eq!(agent.explain(handle).await.unwrap().cap, held.cap - 8);
    }
}

/// SEC-7.11-REGISTER: a policy lowers the ceiling of the value it comes with, and of no other one,
/// whatever lineage it proposes.
#[tokio::test]
async fn a_policy_lowers_no_other_values_ceiling() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let value = bearer();
    let other = policy_for_token(&creator, key, env.now());
    import(&custodian, &creator, &other, &bearer(), env.now()).await;
    let first = policy_for_token(&creator, key, env.now());
    import(&custodian, &creator, &first, &value, env.now()).await;
    let cap = custodian.explain(other.handle).await.unwrap().cap;

    let mut second = policy_for_token(&creator, key, env.now());
    second.lineage = other.lineage;
    second.q_l = Some(cap - 8);
    import(&custodian, &creator, &second, &value, env.now()).await;
    for (handle, expected) in [
        (other.handle, cap),
        (first.handle, cap - 8),
        (second.handle, cap - 8),
    ] {
        assert_eq!(custodian.explain(handle).await.unwrap().cap, expected);
    }
}

/// SEC-7.11-BACKUP: custodian keys are backed up only on opt-in with the exact declaration, and
/// only wrapped under the recovery key; the restored keys are the same custodian's.
#[tokio::test]
async fn custodian_keys_are_backed_up_only_on_opt_in_with_the_declaration() {
    let env = Env::new();
    let custodian = env.open().await;
    let recovery = rtk_crypto::X25519Secret::generate(&mut OsRng);
    let refused = custodian
        .keys()
        .backup(recovery.public_key(), "back up my keys")
        .unwrap_err();
    assert_eq!(refused.outcome, Outcome::CeremonyRequired);
    let backup = custodian
        .keys()
        .backup(recovery.public_key(), BACKUP_DECLARATION)
        .unwrap();
    assert_eq!(backup.custodian, custodian.identity().custodian_key);

    let elsewhere = rtk_crypto::MemoryKeyStore::new();
    let (restored, _wrapped) = rtk_custodian::keys::CustodianKeys::restore_backup(
        &backup, &recovery, &elsewhere, &mut OsRng,
    )
    .unwrap();
    assert_eq!(restored.custodian_key(), custodian.identity().custodian_key);
    assert_eq!(restored.statement_key(), custodian.identity().statement_key);
    // Another recovery key opens nothing.
    let wrong = rtk_crypto::X25519Secret::generate(&mut OsRng);
    assert!(
        rtk_custodian::keys::CustodianKeys::restore_backup(&backup, &wrong, &elsewhere, &mut OsRng)
            .is_err()
    );
}

/// DEC-F2-CONFORMANCE: the signed statement names this build, the class earned now and a
/// truthful basis; without a current vendor attestation the basis is `declared`.
#[tokio::test]
async fn the_conformance_statement_is_truthful_about_class_and_basis() {
    let env = Env::new();
    let custodian = env.open().await;
    let statement = custodian.statement().unwrap();
    let body = statement
        .verify(&custodian.identity().statement_key)
        .unwrap();
    assert_eq!(body.build_digest, [7; 32]);
    assert_eq!(body.custodian_key, custodian.identity().custodian_key);
    assert_eq!(body.earned_once_published, CustodianClass::Sc1);
    assert!(!body.attested);
    assert_eq!(body.attested_until, None);
    assert_eq!(
        body.digest().unwrap(),
        statement.statement.digest().unwrap()
    );

    // An attested basis lasts only as long as the attestation; an unlisted construction
    // earns the next lower class.
    let mut input = conformance();
    input.facts.pinned_vendor_attestation = true;
    input.facts.key_build_binding = true;
    input.facts.attested_until = Some(env.now().checked_add(DurationMs::from_mins(10)).unwrap());
    let attested = custodian.conformance_statement(&input).unwrap().statement;
    assert!(attested.attested);
    env.clock.advance(DurationMs::from_mins(11));
    let lapsed = custodian.conformance_statement(&input).unwrap().statement;
    assert_eq!(
        lapsed, attested,
        "KT-published document does not change on reads"
    );
    assert_eq!(
        input.facts.evaluate(env.now()).basis,
        rtk_secrets::custody::ClassBasis::Declared
    );
    assert_eq!(custodian.statement().unwrap(), statement);

    // Until its statement is published, a custodian works at SC-3 whatever it states (§25 F2).
    custodian.establish_conformance(false);
    assert_eq!(custodian.custody().class, CustodianClass::Sc3);
    assert_eq!(custodian.statement().unwrap(), statement);
    custodian.establish_conformance(true);
    assert_eq!(custodian.custody().class, CustodianClass::Sc1);
    drop(custodian);
    let custodian = env.open().await;
    assert_eq!(custodian.statement().unwrap(), statement);
    input.facts.every_construction_listed = false;
    assert_eq!(
        custodian
            .conformance_statement(&input)
            .unwrap()
            .statement
            .earned_once_published,
        CustodianClass::Sc2
    );
}

/// SEC-7.11-TCELL-AVAIL, SEC-7.11-CELL: without a hypervisor backend T-CELL is reported
/// unavailable and a veiled use is refused with `capability-absent`.
#[tokio::test]
async fn veiled_use_is_refused_where_t_cell_is_unavailable() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(AGENT);
    let mut veiled = bound("x", "y", "z", executable(), MraClass::Mra1, EffectClass::E1);
    veiled.name = "veiled:env".into();
    veiled.form = UseForm::Veiled {
        form: ContainedForm::Env,
    };
    veiled.class = UseClass::Veiled;
    veiled.response_alphabet = rtk_secrets::ledger::Charge::bits(2).unwrap();
    let policy = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![veiled],
        Some(3),
        env.now(),
    );
    import(&custodian, &creator, &policy, &bearer(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let answer = custodian
        .use_secret(cell.call(
            &creator,
            &policy,
            "veiled:env",
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await;
    assert_eq!(refusal(&answer), Outcome::CapabilityAbsent);
    // Even credentials installed before this host became a bridge must
    // stay within bound adapters. New tool policies stop at ingest.
    let sender = Creator::new(1);
    let shared = policy_for_token(&sender, key, env.now());
    let gift = import_payload(&custodian, &sender, &shared, &bearer(), env.now()).await;
    custodian.serve_bridge();
    assert_eq!(
        custodian
            .accept(gift, sender.facts(IngestOrigin::Import))
            .await
            .unwrap_err()
            .outcome,
        Outcome::UnsupportedForRecipient
    );
    let outside = Outcome::SecretUseDenied {
        reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
    };
    let answer = custodian
        .use_secret(cell.call(
            &creator,
            &policy,
            "veiled:env",
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await;
    assert_eq!(refusal(&answer), outside);
    let value = bearer();
    let request = creator.request(&policy, IngestOrigin::Import, key, value.len(), env.now());
    assert_eq!(
        custodian
            .put(&creator.context(), request, Zeroizing::new(value))
            .await,
        IngestAnswer::Refused(outside)
    );
    let bound = policy_for_token(&creator, key, env.now());
    import(&custodian, &creator, &bound, &bearer(), env.now()).await;
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert!(matches!(
        explanation.t_cell,
        TCellStatus::Unavailable { .. }
    ));
}

/// SEC-7.11-FENCING (SQLite): a custodian that takes over the anchored head fences the previous
/// holder; the stale holder's next commit fails and it stops serving.
#[tokio::test]
async fn a_takeover_fences_the_previous_holder_on_sqlite() {
    let env = Env::new();
    let first = env.open().await;
    let creator = Creator::new(1);
    let key = first.identity().custodian_key;
    let policy = policy_for_token(&creator, key, env.now());
    import(&first, &creator, &policy, &bearer(), env.now()).await;

    let second = env.open().await;
    let fencing = second.take_over().await.unwrap();
    assert!(fencing >= 2);
    let stale = first.revoke(policy.handle).await.unwrap_err();
    assert_eq!(stale.outcome, Outcome::Fenced);
    assert_eq!(first.halted().await, Some(Outcome::Fenced));
    assert_eq!(
        first.explain(policy.handle).await.unwrap_err().outcome,
        Outcome::Fenced
    );
    // The new holder commits.
    second.revoke(policy.handle).await.unwrap();
    assert!(second.explain(policy.handle).await.unwrap().revoked);
    // A third holder fences the second in turn.
    let third = env.open().await;
    assert!(third.take_over().await.unwrap() > fencing);
    assert_eq!(
        second.burn(policy.handle).await.unwrap_err().outcome,
        Outcome::Fenced
    );
}

#[tokio::test]
async fn takeover_rejects_a_consistent_sqlite_rollback() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let policy = policy_for_token(&creator, custodian.identity().custodian_key, env.now());
    import(&custodian, &creator, &policy, &bearer(), env.now()).await;
    let conn = rusqlite::Connection::open(env.db()).unwrap();
    for table in ["custodian_head", "custodian_records", "custodian_verifier"] {
        conn.execute_batch(&format!(
            "CREATE TEMP TABLE saved_{table} AS SELECT * FROM {table}"
        ))
        .unwrap();
    }
    custodian.revoke(policy.handle).await.unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    for table in ["custodian_head", "custodian_records", "custodian_verifier"] {
        conn.execute_batch(&format!(
            "DELETE FROM {table}; INSERT INTO {table} SELECT * FROM saved_{table}"
        ))
        .unwrap();
    }
    conn.execute_batch("COMMIT").unwrap();
    assert_eq!(
        custodian.take_over().await.unwrap_err().outcome,
        Outcome::PolicyDenied
    );
    assert_eq!(custodian.halted().await, Some(Outcome::PolicyDenied));
}

#[tokio::test]
async fn sqlite_startup_reads_one_snapshot_while_another_instance_commits() {
    let env = Env::new();
    let writer = env.open().await;
    let creator = Creator::new(1);
    let policy = policy_for_token(&creator, writer.identity().custodian_key, env.now());
    import(&writer, &creator, &policy, &bearer(), env.now()).await;
    let writes = async {
        for _ in 0..40 {
            writer.revoke(policy.handle).await.unwrap();
        }
    };
    let reads = async {
        for _ in 0..40 {
            let reader = env.open().await;
            assert_eq!(reader.halted().await, None);
        }
    };
    tokio::join!(writes, reads);
}

/// SEC-7.11-REVOKE-BURN: revoke stops further uses and burn deletes the envelope; neither
/// un-discloses, and every lifecycle event is in the signed use ledger.
#[tokio::test]
async fn revoke_and_burn_are_recorded_and_burn_deletes_the_envelope() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let policy = policy_for_token(&creator, key, env.now());
    import(&custodian, &creator, &policy, &bearer(), env.now()).await;
    custodian.revoke(policy.handle).await.unwrap();
    custodian.burn(policy.handle).await.unwrap();
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert!(explanation.revoked && explanation.burned);
    let events: Vec<_> = explanation
        .ledger
        .iter()
        .map(|e| {
            e.verify(&custodian.identity().statement_key).unwrap();
            e.statement.event.clone()
        })
        .collect();
    assert_eq!(
        events,
        vec![
            rtk_custodian::LedgerEvent::Revocation,
            rtk_custodian::LedgerEvent::Burn
        ]
    );
}

#[tokio::test]
async fn burning_twice_also_removes_the_staged_rotation_on_reopen() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy_for_token(&creator, key, env.now());
    import(
        &custodian,
        &creator,
        &policy,
        &Zeroizing::new(bearer()),
        env.now(),
    )
    .await;
    policy.generation.0 += 1;
    let value = Zeroizing::new(bearer());
    let request = creator.request(&policy, IngestOrigin::Import, key, value.len(), env.now());
    assert!(matches!(
        custodian.put(&creator.context(), request, value).await,
        IngestAnswer::PendingActivation { .. }
    ));
    let pending = || {
        rusqlite::Connection::open(env.db())
            .unwrap()
            .query_row(
                "SELECT count(*) FROM custodian_records WHERE key LIKE 'pending/%'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(pending(), 1);
    custodian.burn(policy.handle).await.unwrap();
    custodian.burn(policy.handle).await.unwrap();
    drop(custodian);
    let custodian = env.open().await;
    assert_eq!(pending(), 0);
    assert!(custodian.explain(policy.handle).await.unwrap().burned);
    let device = device_key();
    let confirmation = creator.confirm(&device, policy.handle, policy.generation, env.now());
    assert!(matches!(
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &confirmation,
                &device.verifying_key(),
                &[]
            )
            .await,
        IngestAnswer::Refused(Outcome::NotFound)
    ));
}

#[tokio::test]
async fn acceptance_replaces_the_import_label_with_the_new_generation_origin() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy_for_token(&creator, key, env.now());
    import(
        &custodian,
        &creator,
        &policy,
        &Zeroizing::new(bearer()),
        env.now(),
    )
    .await;
    policy.generation.0 += 1;
    policy.lineage = rtk_types::LineageId::from_bytes(random16());
    let mut request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    request.display_name = "generated successor".into();
    let payload = sealed(
        custodian
            .generate(
                &creator.context(),
                request,
                GenerateSpec::Token { bytes: 32 },
            )
            .await,
    );
    custodian
        .accept(payload, creator.facts(IngestOrigin::Generate))
        .await
        .unwrap();
    drop(custodian);
    let held = env.open().await.explain(policy.handle).await.unwrap();
    assert_eq!(held.creation, IngestOrigin::Generate);
    assert_eq!(held.handle.display_name(), "generated successor");
}

#[tokio::test]
async fn only_the_same_device_import_confirmation_recovers_the_sealed_reply_until_install() {
    let env = Env::new();
    let creator = Creator::new(1);
    let custodian = env.open().await;
    let target = rtk_crypto::X25519Secret::generate(&mut OsRng).public_key();
    custodian.vouch_for_recipients();
    let policy = policy_for_token(&creator, target, env.now());
    let value = Zeroizing::new(bearer());
    let request = creator.request(
        &policy,
        IngestOrigin::ImportFromDevice,
        target,
        value.len(),
        env.now(),
    );
    assert!(matches!(
        custodian.put(&creator.context(), request, value).await,
        IngestAnswer::PendingActivation { .. }
    ));
    let device = device_key();
    let confirm = creator.confirm(&device, policy.handle, policy.generation, env.now());
    let first = sealed(
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &confirm,
                &device.verifying_key(),
                &[],
            )
            .await,
    );
    drop(custodian);
    let custodian = env.open().await;
    custodian.vouch_for_recipients();
    let different = creator.confirm(&device, policy.handle, policy.generation, env.now());
    assert!(matches!(
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &different,
                &device.verifying_key(),
                &[]
            )
            .await,
        IngestAnswer::Refused(Outcome::CeremonyRequired)
    ));
    let retry = async || {
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &confirm,
                &device.verifying_key(),
                &[],
            )
            .await
    };
    assert!(sealed(retry().await) == first);
    custodian
        .finish_import(policy.handle, policy.generation)
        .await
        .unwrap();
    assert!(matches!(
        retry().await,
        IngestAnswer::Refused(Outcome::NotFound)
    ));
}

#[tokio::test]
async fn retiring_the_expired_generation_keeps_a_newer_upload() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy_for_token(&creator, key, env.now());
    policy.expires = env.now().saturating_add(DurationMs::from_mins(2));
    import(
        &custodian,
        &creator,
        &policy,
        &Zeroizing::new(bearer()),
        env.now(),
    )
    .await;
    let first = policy.generation;
    policy.generation.0 += 1;
    policy.expires = env.now().saturating_add(DurationMs::from_days(1));
    let value = Zeroizing::new(bearer());
    let request = creator.request(&policy, IngestOrigin::Import, key, value.len(), env.now());
    assert!(matches!(
        custodian.put(&creator.context(), request, value).await,
        IngestAnswer::PendingActivation { .. }
    ));
    env.clock.advance(DurationMs::from_mins(2));
    custodian.retire(policy.handle, first).await.unwrap();
    drop(custodian);
    let custodian = env.open().await;
    let held = custodian.explain(policy.handle).await.unwrap();
    assert!(held.burned && !held.revoked);
    let device = device_key();
    let confirm = creator.confirm(&device, policy.handle, policy.generation, env.now());
    let payload = sealed(
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &confirm,
                &device.verifying_key(),
                &[],
            )
            .await,
    );
    custodian
        .accept(payload, creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    custodian.retire(policy.handle, first).await.unwrap();
    assert!(!custodian.explain(policy.handle).await.unwrap().burned);
}

mod untrusted_input {
    use proptest::prelude::*;
    use rtk_custodian::PolicyBundle;
    use rtk_custodian::protocol::{GateCall, IngestCall, RelayNarrowing};

    proptest! {
        /// The policy bytes of a received `secret` message, the frames on both sockets and a
        /// relay narrowing are untrusted: decoding arbitrary bytes returns a typed error or a
        /// value, never a panic.
        #[test]
        fn decoding_untrusted_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = PolicyBundle::decode(&bytes);
            let limits = rtk_codec::Limits { max_size: 1024 * 1024, max_depth: 48, max_seq_len: 65536 };
            let _ = rtk_codec::from_slice_with_limits::<GateCall>(&bytes, limits);
            let _ = rtk_codec::from_slice_with_limits::<IngestCall>(&bytes, limits);
            let _ = rtk_codec::from_slice_with_limits::<RelayNarrowing>(&bytes, limits);
            use rtk_custodian::verifier::{OnlineRequest, Barrier, Ballot};
            let _ = rtk_codec::from_slice_with_limits::<OnlineRequest>(&bytes, limits);
            let _ = rtk_codec::from_slice_with_limits::<rtk_proto::Signed<Barrier>>(&bytes, limits);
            let _ = rtk_codec::from_slice_with_limits::<rtk_proto::Signed<Ballot>>(&bytes, limits);
        }
    }
}

/// F2: a generator's known key kind cannot be relabeled to evade the custody floor.
#[tokio::test]
async fn generation_refuses_a_declared_kind_that_contradicts_the_generator() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let policy = policy_for_token(&creator, key, env.now());
    for spec in [GenerateSpec::Ed25519SigningKey, GenerateSpec::MacKey] {
        let request = creator.request(
            &policy,
            rtk_proto::IngestOrigin::Generate,
            key,
            0,
            env.now(),
        );
        assert_eq!(
            custodian.generate(&creator.context(), request, spec).await,
            IngestAnswer::Refused(Outcome::PolicyDenied)
        );
    }
    assert_eq!(
        custodian.explain(policy.handle).await.unwrap_err().outcome,
        Outcome::NotFound
    );
}

/// The custodian applies the organization's own classifications to an ordinary bearer.
/// The gate cannot omit the signed floor, even if this custodian itself earns SC-1.
#[tokio::test]
async fn origin_designations_must_travel_in_the_signed_policy() {
    for designation in ["minting", "production"] {
        let env = Env::new();
        std::fs::write(
            env.dir.path().join("custody-policy.json"),
            serde_json::json!({(designation): ["https://api.acme.test"]}).to_string(),
        )
        .unwrap();
        let home = env.open().await;
        let key = home.identity().custodian_key;
        let creator = Creator::new(1);
        let mut p = policy(
            &creator,
            key,
            SecretKind::Token,
            vec![token_clause(api())],
            None,
            env.now(),
        );
        let put = async |p: &rtk_secrets::policy::UsePolicy| {
            let value = bearer();
            home.put(
                &creator.context(),
                creator.request(p, IngestOrigin::Import, key, value.len(), env.now()),
                Zeroizing::new(value),
            )
            .await
        };
        assert_eq!(put(&p).await, IngestAnswer::Refused(Outcome::PolicyDenied));
        let observed = rtk_custodian::serve::answer_gate(
            &home,
            GateCall::Classify {
                uses: p.uses.clone(),
                evidence: p.evidence.clone(),
            },
        )
        .await;
        p.evidence.destination_mints = designation == "minting";
        p.evidence.production = designation == "production";
        assert_eq!(observed, GateAnswer::Classified(p.evidence.clone()));
        assert!(matches!(
            put(&p).await,
            IngestAnswer::PendingActivation { .. }
        ));
    }
}

#[test]
fn invalid_designations_cannot_silently_disable_the_floor() {
    let env = Env::new();
    for file in [
        r#"{"mint":["https://api.acme.test"]}"#,
        r#"{"production":["https://api.acme.test/path"]}"#,
        r#"{"minting_scopes":{"https://api.acme.test":["read issue:keys"]}}"#,
    ] {
        std::fs::write(env.dir.path().join("custody-policy.json"), file).unwrap();
        assert!(rtk_custodian::Designations::load(env.dir.path()).is_err());
    }
}

/// F2 applies when an envelope arrives, before this receiver can use or register its value.
#[tokio::test]
async fn accepting_an_envelope_enforces_the_custodian_floor_before_use() {
    let source_env = Env::new();
    let source = source_env.open().await;
    source.vouch_for_recipients();
    let receiver_env = Env::new();
    let mut config = receiver_env.config();
    config.conformance.facts.claimed = CustodianClass::Sc2;
    let receiver = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut p = policy(
        &creator,
        receiver.identity().custodian_key,
        SecretKind::Token,
        vec![token_clause(api())],
        None,
        source_env.now(),
    );
    p.evidence.production = true;
    let value = bearer();
    let request = creator.request(
        &p,
        IngestOrigin::Import,
        receiver.identity().custodian_key,
        value.len(),
        source_env.now(),
    );
    assert!(matches!(
        source
            .put(&creator.context(), request, Zeroizing::new(value))
            .await,
        rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
    ));
    let device = device_key();
    let confirmation = creator.confirm(&device, p.handle, p.generation, source_env.now());
    let payload = sealed(
        source
            .activate(
                &creator.context(),
                p.handle,
                &confirmation,
                &device.verifying_key(),
                &[],
            )
            .await,
    );
    let error = receiver
        .accept(payload, creator.facts(IngestOrigin::Import))
        .await
        .unwrap_err();
    assert_eq!(error.outcome, Outcome::UnsupportedForRecipient);
    assert_eq!(
        receiver.explain(p.handle).await.unwrap_err().outcome,
        Outcome::NotFound
    );
}

#[tokio::test]
async fn secret_frames_remain_bounded_on_partial_reads_and_disconnects() {
    use tokio::io::AsyncWriteExt;
    for len in [1usize, 8193, 65536] {
        let (mut sender, mut receiver) = tokio::io::duplex(1024);
        let payload = vec![0x99; len];
        let send = async {
            sender.write_all(&(len as u32).to_be_bytes()).await.unwrap();
            sender.write_all(&payload).await.unwrap();
        };
        let receive = rtk_ipc::read_secret_frame(&mut receiver, len);
        let (_, value) = tokio::join!(send, receive);
        assert_eq!(value.unwrap().as_slice(), payload);
    }
    let (mut sender, mut receiver) = tokio::io::duplex(1024);
    sender.write_all(&100u32.to_be_bytes()).await.unwrap();
    sender.write_all(b"partial secret").await.unwrap();
    sender.shutdown().await.unwrap();
    assert!(matches!(
        rtk_ipc::read_secret_frame(&mut receiver, 100).await,
        Err(rtk_ipc::IpcError::UnexpectedEof)
    ));
    let (mut sender, mut receiver) = tokio::io::duplex(1024);
    sender.write_all(&101u32.to_be_bytes()).await.unwrap();
    assert!(matches!(
        rtk_ipc::read_secret_frame(&mut receiver, 100).await,
        Err(rtk_ipc::IpcError::FrameTooLarge { .. })
    ));
}

#[tokio::test]
async fn recognizable_import_patterns_have_no_leakage_budget() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    for value in [
        "Aa".repeat(16),
        format!("unrecognized-prefix_{}", "Aa".repeat(16)),
        "Password123Password123Password123!".into(),
        "Abcdefghijklmnopqrstuvwxyz0123456789".into(),
        format!("foo_{}", "bX7mQ2rT9vK5".repeat(4)),
        "1qaz2wsx3edc4rfv5tgb6yhn".into(),
    ] {
        let policy = policy_for_token(&creator, custodian.identity().custodian_key, env.now());
        import(&custodian, &creator, &policy, value.as_bytes(), env.now()).await;
        assert_eq!(custodian.explain(policy.handle).await.unwrap().cap, 0);
    }
}

#[tokio::test]
async fn dotted_bearers_estimate_only_the_secret_part() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let signature = data_encoding::BASE64URL_NOPAD.encode(&random32());
    let header = data_encoding::BASE64URL_NOPAD.encode(br#"{"alg":"HS256"}"#);
    let payload = data_encoding::BASE64URL_NOPAD.encode(br#"{"sub":"public-user"}"#);
    for (value, expected_cap) in [
        (
            [
                "ya",
                "29.",
                &signature,
                "~",
                &data_encoding::BASE64URL_NOPAD.encode(&random16()),
            ]
            .concat(),
            48,
        ),
        (format!("{header}.{payload}.{signature}"), 48),
        (format!("{header}.{}.weak", payload.repeat(30)), 0),
    ] {
        let policy = policy_for_token(&creator, custodian.identity().custodian_key, env.now());
        import(&custodian, &creator, &policy, value.as_bytes(), env.now()).await;
        assert_eq!(
            custodian.explain(policy.handle).await.unwrap().cap,
            expected_cap
        );
    }
}

/// §7.11 `reveal`, §12.9, §20.1, §17.5: the custodian lets a value out only for a reveal the
/// creator's policy permits, confirmed by the recipient's separate device over exactly this
/// reveal, and only sealed to the key that device generated. `reveal: controller` also needs the
/// creator controller's reveal grant. The reveal makes the secret S3 and is in the use ledger.
#[tokio::test]
async fn a_reveal_is_sealed_to_the_confirming_devices_key_only() {
    use rtk_custodian::serve::gate;
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let now = env.now();
    let mut policy = policy_for_token(&creator, key, now);
    policy.reveal = Reveal::Controller;
    let trace = std::sync::Arc::new(rtk_env::MemorySink::new());
    assert!(custodian.trace_decisions(trace.clone()));
    reveal_generation(&custodian, &creator, &policy, now).await;
    policy.generation.0 += 1;
    reveal_generation(&custodian, &creator, &policy, now).await;
    assert!(decided_again(&trace).0 >= 2, "each generation was revealed");

    // Neither reply reached the endpoint. Replacing the first policy and
    // burning the second must leave both signed records ready for delivery.
    custodian.burn(policy.handle).await.unwrap();
    drop(custodian);
    let sockets = serve(&env, env.open().await, &creator).await;
    let GateAnswer::Ledger(entries) = gate(
        &sockets.gate,
        &sockets.gate_token,
        &GateCall::Unposted {
            principal: principal(AGENT),
            after: 0,
        },
    )
    .await
    .unwrap() else {
        panic!("unposted reveals")
    };
    let generations: Vec<_> = entries
        .iter()
        .filter(|e| matches!(e.statement.event, rtk_custodian::LedgerEvent::Reveal { .. }))
        .map(|e| e.statement.scope.unwrap().generation.0)
        .collect();
    assert_eq!(generations, [1, 2]);
    sockets.shutdown.send(()).unwrap();
    sockets.task.await.unwrap().unwrap();
}

async fn reveal_generation(
    custodian: &Custodian,
    creator: &Creator,
    policy: &rtk_secrets::policy::UsePolicy,
    now: rtk_types::Timestamp,
) {
    use rtk_custodian::protocol::{GrantFacts, RevealCall};
    use rtk_proto::{CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision};
    use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind, Destination};
    let value = Zeroizing::new(bearer());
    let payload = import_payload(custodian, creator, policy, &value, now).await;
    let recipient = principal(AGENT);
    let device = device_key();
    let device_id = rtk_types::DeviceId::from_bytes([3; 16]);
    let reveal_key = rtk_crypto::X25519Secret::generate(&mut OsRng);
    let controller = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Controller);
    let grant = rtk_secrets::policy::SignedGrant::sign(
        ControllerGrant {
            kind: ControllerGrantKind::Reveal,
            creator: creator.principal,
            handle: policy.handle,
            generation: policy.generation,
            recipient,
            destination: Destination::Executable {
                digest: [0; 32],
                arguments: Vec::new(),
            },
            use_name: "reveal".into(),
            expires: policy.expires,
            acknowledgment: "reveal".into(),
        },
        &controller,
    )
    .unwrap();
    let facts = GrantFacts {
        grant: grant.clone(),
        key: Some(controller.verifying_key()),
        passkey: None,
        human: true,
        separation: rtk_types::ControllerSeparation::Cc1,
        user_verified: true,
        ceremony_completed: true,
    };
    let holder = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Session);
    let call = |grant: Option<GrantFacts>, rendered: rtk_proto::RenderedDigest| RevealCall {
        handle: policy.handle,
        payload: payload.clone(),
        accept: creator.facts(IngestOrigin::Import),
        recipient,
        device: device_id,
        reveal_key: reveal_key.public_key(),
        token: creator.token(policy, &holder.verifying_key(), now),
        holder: holder.verifying_key().to_bytes(),
        facts: gate_facts(now),
        grants: grant.into_iter().collect(),
        confirmation: rtk_proto::Signed::sign(
            CeremonyConfirmation {
                proposal: rtk_types::ProposalId::from_bytes(random16()),
                class: CeremonyClass::SecretReveal,
                decision: CeremonyDecision::Confirm,
                rendered,
                channel: CeremonyChannel::SeparateDevice,
                device: device_id,
                confirmed_at: now,
            },
            &device,
        )
        .unwrap(),
        device_key: device.verifying_key(),
        evidence: None,
    };
    let digest = |grants: &[_]| {
        rtk_custodian::reveal::reveal_digest(
            policy,
            recipient,
            device_id,
            &reveal_key.public_key(),
            grants,
        )
    };
    if policy.generation.0 == 1 {
        // Whose key the confirming device's is, only the endpoint says: a custodian apart from it
        // reveals nothing on that word, however well the call fits together.
        assert_eq!(
            custodian
                .reveal(call(
                    Some(facts.clone()),
                    digest(std::slice::from_ref(&grant))
                ))
                .await
                .unwrap_err()
                .outcome,
            Outcome::CapabilityAbsent
        );
        custodian.vouch_for_recipients();
    }
    // A confirmation of a reveal to another key, or without the controller's grant, opens
    // nothing.
    let other = rtk_crypto::X25519Secret::generate(&mut OsRng).public_key();
    let elsewhere = rtk_custodian::reveal::reveal_digest(
        policy,
        recipient,
        device_id,
        &other,
        std::slice::from_ref(&grant),
    );
    assert_eq!(
        custodian
            .reveal(call(Some(facts.clone()), elsewhere))
            .await
            .unwrap_err()
            .outcome,
        Outcome::CeremonyRequired
    );
    assert_eq!(
        custodian
            .reveal(call(None, digest(&[])))
            .await
            .unwrap_err()
            .outcome,
        Outcome::CeremonyRequired
    );
    // An andon in force (or a missing right or approval) as the gate found it stops a reveal.
    let mut paused = call(Some(facts.clone()), digest(std::slice::from_ref(&grant)));
    paused.facts.andon_clear = false;
    assert_eq!(
        custodian.reveal(paused).await.unwrap_err().outcome,
        Outcome::PolicyDenied
    );
    let (sealed, ledger) = custodian
        .reveal(call(Some(facts), digest(std::slice::from_ref(&grant))))
        .await
        .unwrap();
    assert_eq!(
        (sealed.device, sealed.custodian_key),
        (device_id, reveal_key.public_key())
    );
    let shown = rtk_crypto::hpke_open(
        &reveal_key,
        rtk_custodian::reveal::REVEAL_INFO,
        &rtk_custodian::reveal::reveal_aad(policy, recipient, device_id),
        &sealed.envelope,
    )
    .unwrap();
    assert!(shown.as_slice() == value.as_slice());
    assert!(matches!(
        ledger.statement.event,
        rtk_custodian::LedgerEvent::Reveal { device, .. } if device == device_id
    ));
    let explained = custodian.explain(policy.handle).await.unwrap();
    assert!(
        explained
            .advice
            .iter()
            .any(|advice| advice.starts_with(rtk_custodian::lifecycle::ROTATE_AT_SOURCE)),
        "a revealed secret is S3: rotate it at its source"
    );
    assert_eq!(explained.policy.generation, policy.generation);
    assert_eq!(explained.mode, rtk_secrets::custody::CarryMode::S3);
    assert!(
        explained
            .handle
            .labels()
            .iter()
            .any(|line| line == "Advisory, no bound.")
    );
}

/// §7.11 "Backups": a restore replaces the custodian's whole store. The custodian stops for it
/// only while it holds no secret, accepted or pending its activation, and from then on takes
/// none (`target-unavailable`), until a restore that was not kept resumes it.
#[tokio::test]
async fn a_custodian_stopped_for_a_restore_takes_no_secret_until_it_resumes() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let value = bearer();
    let imported = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![token_clause(executable())],
        None,
        env.now(),
    );
    let context = creator.context();
    let put = || {
        custodian.put(
            &context,
            creator.request(&imported, IngestOrigin::Import, key, value.len(), env.now()),
            Zeroizing::new(value.clone()),
        )
    };
    custodian.stop_for_restore().await.unwrap();
    assert_eq!(
        put().await,
        IngestAnswer::Refused(Outcome::TargetUnavailable)
    );
    assert_eq!(
        custodian.stop_for_restore().await.unwrap_err().outcome,
        Outcome::TargetUnavailable,
        "one restore at a time"
    );
    custodian.resume_without_restore().await;
    assert!(matches!(
        put().await,
        IngestAnswer::PendingActivation { .. }
    ));
    assert_eq!(
        custodian.stop_for_restore().await.unwrap_err().outcome,
        Outcome::PolicyDenied,
        "a pending import is held"
    );
}

/// §7.7: a custodian that must not go on ends with everything in it, and names it. Unlike a restore
/// this also ends one that holds a secret or halted before. Nothing is taken after it.
#[tokio::test]
async fn a_custodian_that_makes_room_for_another_names_what_it_held() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let value = bearer();
    let imported = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![token_clause(executable())],
        None,
        env.now(),
    );
    let context = creator.context();
    let put = || {
        custodian.put(
            &context,
            creator.request(&imported, IngestOrigin::Import, key, value.len(), env.now()),
            Zeroizing::new(value.clone()),
        )
    };
    assert!(custodian.held().await.is_empty());
    assert!(matches!(
        put().await,
        IngestAnswer::PendingActivation { .. }
    ));
    let held = custodian.held().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].handle, imported.handle);
    assert_eq!(held[0].creator, imported.creator);
    // Naming it ended nothing: the custodian still answers for itself.
    assert_eq!(custodian.halted().await, None);
    assert_eq!(custodian.stop_for_successor().await, held);
    assert_eq!(
        put().await,
        IngestAnswer::Refused(Outcome::TargetUnavailable)
    );
    // One that halted still says what ends with it.
    assert_eq!(custodian.stop_for_successor().await, held);
}

/// SEC-7.11-BACKUP (§7.9 "Endpoint backups", §7.11 "Backups"): a custody backup holds the keys
/// and the held secrets, sealed to the recovery key, on opt-in only; a secret with a partitioned
/// budget slice is never in it. A new custodian on another host that adopts it is the same
/// custodian, holds the backed-up secret and uses it, gets no charged-channel budget for it
/// (a restore never re-mints leakage), and never accepts the left-out partitioned secret again,
/// so no restore re-spends its count, nor a revoked secret, so none is revived. A custodian with
/// state adopts no backup.
#[tokio::test]
async fn a_custody_backup_restores_the_held_secrets_but_never_a_partitioned_slice() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut uncounted = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![token_clause(executable())],
        None,
        env.now(),
    );
    // A signed charged-channel ceiling below the default.
    uncounted.q_l = Some(16);
    let sliced = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![token_clause(executable())],
        Some(3),
        env.now(),
    );
    let revoked = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![token_clause(executable())],
        None,
        env.now(),
    );
    let payload = import_payload(&custodian, &creator, &sliced, &bearer(), env.now()).await;
    let kept = import_payload(&custodian, &creator, &uncounted, &bearer(), env.now()).await;
    let gone = import_payload(&custodian, &creator, &revoked, &bearer(), env.now()).await;
    for message in [&kept, &payload, &gone] {
        custodian
            .accept(message.clone(), creator.facts(IngestOrigin::Import))
            .await
            .unwrap();
    }
    custodian.revoke(revoked.handle).await.unwrap();
    let code = rtk_crypto::X25519Secret::generate(&mut OsRng);
    let recovery = code.public_key();
    assert_eq!(
        custodian
            .backup_custody(recovery, "back up my keys", &Default::default())
            .await
            .unwrap_err()
            .outcome,
        Outcome::CeremonyRequired
    );
    // One the daemon does not find to stand stays out, though nothing ended it here yet.
    // Nor does one that stands in a newer generation than this custodian holds.
    let named = |generation| {
        [&sliced, &uncounted, &revoked]
            .map(|policy| {
                (
                    policy.recipients[0].principal,
                    policy.handle,
                    rtk_types::Generation(generation),
                )
            })
            .into()
    };
    let standing = named(1);
    for other in [Default::default(), named(2)] {
        let (_, none) = custodian
            .backup_custody(recovery, BACKUP_DECLARATION, &other)
            .await
            .unwrap();
        assert!(none.included.is_empty());
    }
    let (backup, included) = custodian
        .backup_custody(recovery, BACKUP_DECLARATION, &standing)
        .await
        .unwrap();
    assert_eq!(
        included
            .included
            .iter()
            .map(|(_, handle, _)| *handle)
            .collect::<Vec<_>>(),
        vec![uncounted.handle],
        "the partitioned and the revoked secrets are left out"
    );
    let elsewhere = Env::new();
    let other = rtk_crypto::MemoryKeyStore::new();
    // Another recovery key opens nothing, and what opens one backup opens no other.
    let stranger = rtk_crypto::X25519Secret::generate(&mut OsRng);
    assert_eq!(
        rtk_custodian::backup::unwrap_key(&backup, &stranger)
            .unwrap_err()
            .outcome,
        Outcome::DecryptFailed
    );
    let seed = rtk_custodian::backup::unwrap_key(&backup, &code).unwrap();
    let (later, _) = custodian
        .backup_custody(recovery, BACKUP_DECLARATION, &standing)
        .await
        .unwrap();
    assert!(
        rtk_custodian::backup::RestoredCustody::open(&later, &seed, &other, &mut OsRng).is_err()
    );
    assert!(
        rtk_custodian::backup::RestoredCustody::open(&backup, &[7; 32], &other, &mut OsRng)
            .is_err()
    );
    let restored = rtk_custodian::backup::RestoredCustody::open(
        &backup,
        &seed,
        elsewhere.key_store.as_ref(),
        &mut OsRng,
    )
    .unwrap();
    // A custodian with state adopts no backup.
    assert!(
        Custodian::open_restored(env.config(), &restored)
            .await
            .is_err()
    );
    // Nor does a deployment member: its seeds are the deployment's, not one custodian's.
    let member_env = Env::new();
    let mut member = member_env.config();
    member.deployment_keys = Some(std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new()));
    let opened = rtk_custodian::backup::RestoredCustody::open(
        &backup,
        &seed,
        member_env.key_store.as_ref(),
        &mut OsRng,
    )
    .unwrap();
    assert_eq!(
        Custodian::open_restored(member, &opened)
            .await
            .err()
            .unwrap()
            .outcome,
        Outcome::CapabilityAbsent
    );
    let adopted = Custodian::open_restored(elsewhere.config(), &restored)
        .await
        .unwrap();
    assert_eq!(adopted.identity(), custodian.identity());
    let explanation = adopted.explain(uncounted.handle).await.unwrap();
    assert_eq!(
        explanation.remaining_bits, 0.0,
        "a restore re-mints no leakage budget"
    );
    // The backed-up secret's message, delivered again, is the generation held: nothing changes.
    adopted
        .accept(kept, creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    assert_eq!(
        adopted
            .explain(uncounted.handle)
            .await
            .unwrap()
            .remaining_bits,
        0.0
    );
    assert!(adopted.explain(sliced.handle).await.is_err());
    // The partitioned secret's message, delivered again, is never accepted here.
    assert!(
        adopted
            .accept(payload, creator.facts(IngestOrigin::Import))
            .await
            .is_err()
    );
    assert!(adopted.explain(sliced.handle).await.is_err());
    // Nor is the revoked one revived.
    assert!(
        adopted
            .accept(gone, creator.facts(IngestOrigin::Import))
            .await
            .is_err()
    );
    assert!(adopted.explain(revoked.handle).await.is_err());
}

/// An end that is already recorded stages nothing, so the daemon can repeat it each round.
#[tokio::test]
async fn a_repeated_end_commits_nothing() {
    let env = Env::new();
    let custodian = env.open().await;
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    let policy = policy_for_token(&creator, key, env.now());
    import(&custodian, &creator, &policy, &bearer(), env.now()).await;
    let sequence = || {
        rusqlite::Connection::open(env.db())
            .unwrap()
            .query_row(
                "SELECT sequence FROM custodian_head WHERE id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    custodian
        .retire(policy.handle, policy.generation)
        .await
        .unwrap();
    let mut heads = vec![sequence()];
    custodian
        .retire(policy.handle, policy.generation)
        .await
        .unwrap();
    heads.push(sequence());
    custodian.revoke(policy.handle).await.unwrap();
    heads.push(sequence());
    custodian.revoke(policy.handle).await.unwrap();
    heads.push(sequence());
    custodian.burn(policy.handle).await.unwrap();
    let burned = sequence();
    let missing = rtk_types::SecretHandleId::from_bytes([42; 16]);
    assert_eq!(
        custodian.revoke(missing).await.unwrap_err().outcome,
        rtk_types::Outcome::NotFound
    );
    assert_eq!(sequence(), burned);
    custodian.burn(policy.handle).await.unwrap();
    assert_eq!(sequence(), burned);
    assert_eq!(
        (heads[1] - heads[0], heads[3] - heads[2]),
        (0, 0),
        "commits made by a repeated retirement and a repeated revocation"
    );
}

#[tokio::test]
async fn ambiguous_key_armor_is_only_creator_declared() {
    let env = Env::new();
    let home = env.open().await;
    let creator = Creator::new(1);
    let p = policy(
        &creator,
        home.identity().custodian_key,
        SecretKind::SigningKey,
        vec![token_clause(api())],
        None,
        env.now(),
    );
    let value = [
        "-----BEGIN ",
        "OPENSSH PRIVATE ",
        "KEY-----\n",
        &data_encoding::BASE64.encode(&random32()),
    ]
    .concat();
    let payload = import_payload(&home, &creator, &p, value.as_bytes(), env.now()).await;
    let held = home
        .accept(payload.clone(), creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    for handle in [
        payload.handle,
        held,
        home.explain(p.handle).await.unwrap().handle,
    ] {
        assert!(
            handle
                .labels()
                .iter()
                .any(|label| label == "kind: creator-declared"),
            "{:?}",
            handle.labels()
        );
        assert!(
            !handle
                .labels()
                .iter()
                .any(|label| label == "kind: corroborated")
        );
    }
}

/// PRD §3.9: the custodian opens with the deployment's own bounds, and refuses a cadence that its
/// monitor cannot keep.
#[tokio::test]
async fn a_custodian_refuses_a_monitor_cadence_it_cannot_keep() {
    use rtk_types::defaults::{Param, Value};
    let env = Env::new();
    let open = async |cadence| {
        let mut config = env.config();
        config
            .bounds
            .set(Param::OrpMonitorCadence, Value::Duration(cadence))
            .unwrap();
        Custodian::open(config).await
    };
    let refused = open(rtk_types::DurationMs::from_mins(1))
        .await
        .err()
        .unwrap();
    assert_eq!(
        refused.outcome,
        Outcome::BoundViolated {
            parameter: Param::OrpMonitorCadence
        }
    );
    open(rtk_types::DurationMs::from_mins(3)).await.unwrap();
}
