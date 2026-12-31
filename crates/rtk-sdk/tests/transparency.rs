//! Direct witness paths and sticky owner alerts through the public endpoint API (PRD §7.6).
mod common;
use std::sync::Arc;

use common::{Member, Pki, system_pki};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_kt::{CheckpointNote, NoteRole, TransparencySigningKey};
use rtk_proto::PrincipalKind;
use rtk_sdk::MonitorState;
use rtk_types::{DurationMs, HasOutcome, Outcome};
#[tokio::test]
async fn the_original_enrollment_certificate_is_expected_but_no_substitute_is() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19510, PrincipalKind::Human).await;
    let identity = alice.endpoint.identity().await.unwrap();
    let first = identity.certificate;
    let mut old = alice.facts.kt[0].clone();
    alice
        .endpoint
        .expect_kt_entry(old.lookup.entry.clone())
        .await
        .unwrap();
    for genuine in [true, false] {
        let mut entry = old.lookup.entry.clone();
        let mut certificate = first.clone();
        if !genuine {
            certificate.statement.device = rtk_types::DeviceId::from_bytes([91; 16]);
        }
        let attribute = rtk_kt::KtAttribute::EnrollmentCertificate(Box::new(certificate));
        let signature = rtk_kt::KtAttribute::CredentialSignature(if genuine {
            identity.credential.signature
        } else {
            first.signature
        });
        entry.attributes = vec![attribute.clone(), signature.clone()];
        let proof = pki.kt_entry(entry);
        let consistency = pki.kt_consistency(old.checkpoint.head());
        let status = alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                consistency,
                proof.lookup.clone(),
                direct(&proof.checkpoint),
            )
            .await
            .unwrap();
        if genuine {
            assert_eq!(status.state, MonitorState::Fresh);
        } else {
            assert_eq!(
                status.alerts,
                vec![
                    rtk_kt::MonitorAlert::UnexpectedAttribute(attribute),
                    rtk_kt::MonitorAlert::UnexpectedAttribute(signature),
                ]
            );
        }
        old = proof;
    }
}

fn direct(note: &CheckpointNote) -> Vec<(String, CheckpointNote)> {
    vec![("w1".into(), note.clone()), ("w2".into(), note.clone())]
}

#[tokio::test]
async fn broker_cosignatures_alone_never_substitute_for_reaching_the_pinned_witnesses() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19001, PrincipalKind::Human).await;
    let proof = alice.facts.kt[0].clone();
    alice
        .endpoint
        .expect_kt_entry(proof.lookup.entry.clone())
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                vec![],
                proof.lookup.clone(),
                vec![]
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                vec![],
                proof.lookup.clone(),
                direct(&proof.checkpoint)
            )
            .await
            .unwrap()
            .state,
        MonitorState::Fresh
    );
    alice.endpoint.monitoring_unavailable().await.unwrap();
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().state,
        MonitorState::Stale
    );
    let forged = vec![
        ("w1".into(), proof.checkpoint.clone()),
        ("w1".into(), proof.checkpoint.clone()),
    ];
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(proof.checkpoint, vec![], proof.lookup, forged)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}
#[tokio::test]
async fn unexpected_self_keys_raise_a_persistent_alert_and_observation_never_approves_them() {
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(Arc::new(clock.clone()));
    let mut alice = Member::enroll(&pki, 19002, PrincipalKind::Human).await;
    let original = alice.facts.kt[0].clone();
    alice
        .endpoint
        .expect_kt_entry(original.lookup.entry)
        .await
        .unwrap();
    let mut unexpected = alice
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement;
    unexpected.device = rtk_types::DeviceId::from_bytes([198; 16]);
    let proof = pki.kt(unexpected);
    let consistency = pki.kt_consistency(original.checkpoint.head());
    let status = alice
        .endpoint
        .monitor_transparency(
            proof.checkpoint.clone(),
            consistency,
            proof.lookup.clone(),
            direct(&proof.checkpoint),
        )
        .await
        .unwrap();
    assert_eq!(status.state, MonitorState::Alert);
    assert_eq!(status.alerts.len(), 1);
    alice.reopen(&pki).await;
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().alerts,
        status.alerts
    );
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                vec![],
                proof.lookup.clone(),
                direct(&proof.checkpoint)
            )
            .await
            .unwrap()
            .state,
        MonitorState::Alert
    );
    // The log's clock may be a little ahead of the owner's (§3.9).
    let behind = DurationMs::from_secs(50);
    clock.set(clock.now().checked_sub(behind).unwrap());
    alice
        .endpoint
        .expect_kt_entry(proof.lookup.entry.clone())
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().state,
        MonitorState::Fresh
    );
    clock.advance(behind);
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                vec![],
                proof.lookup,
                direct(&proof.checkpoint)
            )
            .await
            .unwrap()
            .state,
        MonitorState::Fresh
    );
    alice.reopen(&pki).await;
    assert!(
        alice
            .endpoint
            .transparency_status()
            .await
            .unwrap()
            .alerts
            .is_empty()
    );
}
#[tokio::test]
async fn authenticated_log_forks_stop_the_common_effect_and_secret_gate() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19003, PrincipalKind::Human).await;
    let proof = alice.facts.kt[0].clone();
    alice
        .endpoint
        .expect_kt_entry(proof.lookup.entry)
        .await
        .unwrap();
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    assert!(
        alice
            .endpoint
            .secret_gate_state(space, "send".into())
            .await
            .is_ok()
    );
    let conflict = CheckpointNote::sign(
        rtk_kt::LogHead {
            origin: "sdk.test/kt".into(),
            size: 1,
            root: [99; 32],
        },
        &TransparencySigningKey::from_seed("sdk-kt-log", NoteRole::Log, &[101; 32]).unwrap(),
    )
    .unwrap();
    // There has been no monitoring poll: the remembered admission head is already an anchor.
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(
                conflict.clone(),
                vec![],
                alice.facts.kt[0].lookup.clone(),
                vec![]
            )
            .await
            .unwrap()
            .state,
        MonitorState::Contradicted
    );
    assert_eq!(
        alice
            .endpoint
            .secret_gate_state(space, "send".into())
            .await
            .err()
            .expect("a fork must stop effect-starting authority")
            .outcome(),
        Outcome::PolicyDenied
    );
    let proof = &alice.facts.kt[0];
    let status = alice.endpoint.transparency_status().await.unwrap();
    let fork = &status.forks[0];
    for head in [proof.checkpoint.head(), conflict.head()] {
        assert!(
            fork.description()
                .contains(&data_encoding::HEXLOWER.encode(&head.root))
        );
    }
    assert!(fork.selected.is_none());
    // The broker's own copy of a co-signed head is insufficient.
    let poll = async |votes| {
        alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                vec![],
                proof.lookup.clone(),
                votes,
            )
            .await
    };
    assert!(poll(Vec::new()).await.is_err());
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().state,
        MonitorState::Contradicted
    );
    let fresh = poll(direct(&proof.checkpoint)).await.unwrap();
    assert_eq!(fresh.state, MonitorState::Fresh);
    assert_eq!(
        fresh.forks[0].selected.as_ref(),
        Some(proof.checkpoint.head())
    );
    // Evidence still stops this space. New spaces use the witnessed history.
    assert!(
        alice
            .endpoint
            .secret_gate_state(space, "send".into())
            .await
            .is_err()
    );
    let new_space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .secret_gate_state(new_space, "send".into())
        .await
        .unwrap();
}
#[tokio::test]
async fn a_conflicting_direct_observation_contradicts_even_without_a_witness_quorum() {
    let pki = system_pki();
    let mut alice = Member::enroll(&pki, 19007, PrincipalKind::Human).await;
    let old = alice.facts.kt[0].checkpoint.clone();
    let current = pki.kt(alice
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement);
    let conflict = CheckpointNote::sign(
        rtk_kt::LogHead {
            root: [99; 32],
            ..current.checkpoint.head().clone()
        },
        &TransparencySigningKey::from_seed("sdk-kt-log", NoteRole::Log, &[101; 32]).unwrap(),
    )
    .unwrap();
    assert_ne!(conflict.head().root, current.checkpoint.head().root);
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency_with_prefixes(
                current.checkpoint,
                pki.kt_consistency(old.head()),
                current.lookup,
                vec![("w1".into(), conflict, vec![])],
            )
            .await
            .unwrap()
            .state,
        MonitorState::Contradicted
    );
    alice.reopen(&pki).await;
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().state,
        MonitorState::Contradicted
    );
}

#[tokio::test]
async fn a_larger_head_requires_consistency_with_the_retained_admission_head() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19004, PrincipalKind::Human).await;
    let original = alice.facts.kt[0].clone();
    alice
        .endpoint
        .expect_kt_entry(original.lookup.entry)
        .await
        .unwrap();
    let proof = pki.kt(alice
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement);
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                vec![],
                proof.lookup.clone(),
                direct(&proof.checkpoint)
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                pki.kt_consistency(original.checkpoint.head()),
                proof.lookup,
                direct(&proof.checkpoint)
            )
            .await
            .unwrap()
            .state,
        MonitorState::Fresh
    );
}
#[tokio::test]
async fn conflicting_admission_facts_preserve_the_evidence_and_the_prior_device_facts() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19005, PrincipalKind::Human).await;
    let mut entry = alice.facts.kt[0].lookup.entry.clone();
    entry
        .attributes
        .push(rtk_kt::KtAttribute::IdentityAttestation {
            peer: rtk_types::PrincipalId::from_bytes([195; 16]),
            digest: [196; 32],
        });
    // Deliberate equivocation: a second log history under the same pinned key and origin.
    let mut fork = rtk_kt::TransparencyLog::open(
        "sdk.test/kt",
        rtk_kt::VrfKey::from_secret(&[102; 32]),
        rtk_kt::MemoryStore::new(),
    )
    .unwrap();
    fork.append(
        rtk_kt::LookupIdentifier::Principal(alice.principal),
        entry,
        pki.now(),
    )
    .unwrap();
    let checkpoint = CheckpointNote::sign(
        fork.head(),
        &TransparencySigningKey::from_seed("sdk-kt-log", NoteRole::Log, &[101; 32]).unwrap(),
    )
    .unwrap();
    let rtk_kt::LookupResult::Found(lookup) = fork
        .lookup(rtk_kt::LookupIdentifier::Principal(alice.principal))
        .unwrap()
    else {
        panic!("recorded")
    };
    let mut facts = alice.facts.clone();
    facts.kt = vec![rtk_sdk::KtProof {
        checkpoint,
        lookup: *lookup,
    }];
    assert_eq!(
        alice
            .endpoint
            .record_principal(facts)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().state,
        MonitorState::Contradicted
    );
    assert_eq!(
        alice.endpoint.secret_identity_facts().await.unwrap().kt,
        alice.facts.kt
    );
}

#[tokio::test]
async fn monitoring_retains_the_best_cosigned_prefix_and_does_not_pin_an_unwitnessed_head() {
    let pki = system_pki();
    let mut alice = Member::enroll(&pki, 19008, PrincipalKind::Human).await;
    let initial = alice.facts.kt[0].checkpoint.clone();
    let certificate = alice
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement;
    let prefix = pki.kt(certificate.clone());
    let broker = pki.kt(certificate);
    alice
        .endpoint
        .expect_kt_entry(prefix.lookup.entry.clone())
        .await
        .unwrap();
    let log_key =
        TransparencySigningKey::from_seed("sdk-kt-log", NoteRole::Log, &[101; 32]).unwrap();
    let uncosigned = CheckpointNote::sign(broker.checkpoint.head().clone(), &log_key).unwrap();
    let mut observations: Vec<_> = ["w1", "w2"]
        .into_iter()
        .map(|name| {
            // Real witnesses can each return only their own signature on the same head.
            let signature = prefix
                .checkpoint
                .signatures()
                .iter()
                .find(|s| s.name == name)
                .unwrap();
            let note = CheckpointNote::sign(prefix.checkpoint.head().clone(), &log_key)
                .unwrap()
                .with_signature(signature.clone())
                .unwrap();
            (
                name.into(),
                note,
                pki.kt_consistency(prefix.checkpoint.head()),
            )
        })
        .collect();
    let mut oversized = CheckpointNote::sign(prefix.checkpoint.head().clone(), &log_key).unwrap();
    for index in 0..256 {
        let signature = rtk_kt::NoteSignature {
            name: format!("unrelated-{index}"),
            key_id: 0,
            payload: vec![0; 72],
        };
        match oversized.with_signature(signature) {
            Ok(next) => oversized = next,
            Err(_) => break,
        }
    }
    assert!(
        oversized
            .with_signature(
                prefix
                    .checkpoint
                    .signatures()
                    .iter()
                    .find(|s| s.name == "w1")
                    .unwrap()
                    .clone()
            )
            .is_err(),
        "the fixture fills the adopted signed-note parser's signature capacity"
    );
    // This observation comes first and is individually parseable, but its extra lines
    // must not crowd out the actual quorum or fail an otherwise fresh cycle (§7.6).
    observations.insert(
        0,
        (
            "w3".into(),
            oversized,
            pki.kt_consistency(prefix.checkpoint.head()),
        ),
    );
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency_with_prefixes(
                uncosigned.clone(),
                pki.kt_consistency(initial.head()),
                broker.lookup.clone(),
                observations,
            )
            .await
            .unwrap()
            .state,
        MonitorState::Fresh
    );
    let (_, _, anchor) = alice.endpoint.monitoring_inputs().await.unwrap();
    let anchor = anchor.unwrap();
    assert_eq!(anchor.head(), prefix.checkpoint.head());
    assert!(
        pki.trust().kt.witnesses.count_independent(
            &anchor,
            pki.now(),
            rtk_types::defaults::KT_MAX_STALENESS
        ) >= 2
    );
    alice.reopen(&pki).await;
    assert_eq!(
        alice
            .endpoint
            .monitoring_inputs()
            .await
            .unwrap()
            .2
            .unwrap()
            .head(),
        prefix.checkpoint.head()
    );
    // A later unsupported broker view at the observed size is stale evidence. Only the
    // cosigned prefix is pinned, so the observation cannot manufacture a sticky fork (§7.6).
    let alternate = CheckpointNote::sign(
        rtk_kt::LogHead {
            root: [98; 32],
            ..uncosigned.head().clone()
        },
        &log_key,
    )
    .unwrap();
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency_with_prefixes(
                alternate,
                pki.kt_consistency(prefix.checkpoint.head()),
                broker.lookup,
                vec![],
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        alice.endpoint.transparency_status().await.unwrap().state,
        MonitorState::Fresh
    );
}

#[tokio::test]
async fn directly_reached_witnesses_count_at_verified_prefixes_and_keep_their_original_expiry() {
    use rtk_types::DurationMs;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let alice = Member::enroll(&pki, 19006, PrincipalKind::Human).await;
    let old = alice.facts.kt[0].clone();
    alice
        .endpoint
        .expect_kt_entry(old.lookup.entry)
        .await
        .unwrap();
    clock.advance(DurationMs::from_secs(60));
    let current = pki.kt(alice
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement);
    let consistency = pki.kt_consistency(old.checkpoint.head());
    let observations = || {
        direct(&old.checkpoint)
            .into_iter()
            .map(|(name, note)| (name, note, consistency.clone()))
            .collect()
    };
    let missing = direct(&old.checkpoint)
        .into_iter()
        .map(|(name, note)| (name, note, Vec::new()))
        .collect();
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency_with_prefixes(
                current.checkpoint.clone(),
                consistency.clone(),
                current.lookup.clone(),
                missing
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency_with_prefixes(
                current.checkpoint.clone(),
                consistency.clone(),
                current.lookup.clone(),
                observations()
            )
            .await
            .unwrap()
            .state,
        MonitorState::Fresh
    );
    // The newer broker checkpoint's co-signatures are not direct reachability evidence.
    // Expiry remains at the old witnesses' timestamps, not at the extension's timestamp.
    clock.advance(DurationMs::from_millis(
        rtk_types::defaults::KT_MAX_STALENESS.as_millis() - 60_000 + 1000,
    ));
    assert_eq!(
        alice
            .endpoint
            .monitor_transparency_with_prefixes(
                current.checkpoint,
                vec![],
                current.lookup,
                observations()
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

/// PRD §25 F2, §7.6: a custodian's class rests on the statement digest in its key's KT entry. The
/// device certifies its custodian, its principal's next entry carries it in place of an earlier
/// one, and the owner's own monitor expects exactly that key.
#[tokio::test]
async fn a_certified_custodian_is_published_replaced_and_expected() {
    use rtk_kt::KtAttribute;
    use rtk_types::CustodianClass;
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19004, PrincipalKind::Human).await;
    let endpoint = &alice.endpoint;
    let before = endpoint.kt_entry(None, 10).await.unwrap().unwrap();
    assert!(before.custodian_keys.is_empty());
    let key = |seed: u8| rtk_crypto::X25519Public::from_bytes([seed; 32]);
    let statement_key = alice.endpoint.device_key();
    endpoint
        .certify_custodian(
            key(1),
            statement_key,
            Vec::new(),
            CustodianClass::Sc2,
            [1; 32],
        )
        .await
        .unwrap();
    assert!(!endpoint.custodian_published(before.clone()).await.unwrap());
    let first = endpoint
        .kt_entry(Some(before), 11)
        .await
        .unwrap()
        .expect("a new custodian is news to the log");
    assert_eq!(first.custodian_keys.len(), 1);
    let certificate = &first.custodian_keys[0];
    assert_eq!(
        (
            certificate.device,
            certificate.custodian_key,
            certificate.custodian_class
        ),
        (alice.device, key(1), CustodianClass::Sc2)
    );
    let published = |seed: u8| KtAttribute::CustodianConformance {
        custodian_key: key(seed),
        statement_key,
        earlier: Vec::new(),
        digest: [seed; 32],
    };
    assert!(first.attributes.contains(&published(1)));
    assert!(endpoint.custodian_published(first.clone()).await.unwrap());
    // Certifying the same custodian again is not a change, whatever the time.
    endpoint
        .certify_custodian(
            key(1),
            statement_key,
            Vec::new(),
            CustodianClass::Sc2,
            [1; 32],
        )
        .await
        .unwrap();
    assert!(
        endpoint
            .kt_entry(Some(first.clone()), 12)
            .await
            .unwrap()
            .is_none()
    );

    // An upgrade states a new digest under a new key: the old key and digest leave the entry, and
    // so does the custodian of a device that is not one of the principal's.
    let mut current = first;
    let mut other_device = current.devices[0].clone();
    other_device.device = rtk_types::DeviceId::from_bytes([197; 16]);
    let mut others = current.custodian_keys[0].clone();
    others.device = other_device.device;
    others.custodian_key = key(8);
    current.custodian_keys.push(others.clone());
    current.attributes.push(published(8));
    endpoint
        .certify_custodian(
            key(2),
            statement_key,
            Vec::new(),
            CustodianClass::Sc2,
            [2; 32],
        )
        .await
        .unwrap();
    assert!(!endpoint.custodian_published(current.clone()).await.unwrap());
    let second = endpoint.kt_entry(Some(current), 13).await.unwrap().unwrap();
    assert!(
        !second
            .devices
            .iter()
            .any(|device| device.device == others.device)
    );
    assert_eq!(second.custodian_keys.len(), 1);
    assert_eq!(second.custodian_keys[0].custodian_key, key(2));
    assert!(second.attributes.contains(&published(2)));
    assert!(!second.attributes.contains(&published(1)));
    assert!(!second.attributes.contains(&published(8)));
}

/// A real append after the checkpoint GET and before answering the self-lookup POST.
/// The independent witness paths already serve the new head when the endpoint asks.
#[tokio::test]
async fn monitoring_follows_one_consistent_append_but_never_retries_an_outage() {
    monitor_during_append(false).await;
}

#[tokio::test]
async fn monitoring_follows_an_append_between_checkpoint_and_consistency_proof() {
    monitor_during_append(true).await;
}

async fn monitor_during_append(before_proof: bool) {
    use http_body_util::{BodyExt, Full};
    use hyper::{
        Request,
        body::{Bytes, Incoming},
        service::service_fn,
    };
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let broker = format!("https://127.0.0.1:{port}");
    let ca = rtk_testkit::TestCa::new();
    let network = common::loopback_network(&ca, Arc::new(SystemClock), &[port]);
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let mut pki = system_pki();
    for (seed, witness) in (1u8..).zip(&mut pki.kt_trust.witnesses.witnesses) {
        witness.cosigning_endpoint = format!("{broker}/w{seed}");
        *witness = witness
            .clone()
            .sign_declaration(&common::release::signer(
                seed,
                rtk_crypto::KeyClass::Witness,
            ))
            .unwrap();
    }
    let member = Member::enroll(&pki, 19128, PrincipalKind::Human).await;
    let original = member.facts.kt[0].clone();
    let entry = original.lookup.entry.clone();
    member
        .endpoint
        .expect_kt_entry(entry.clone())
        .await
        .unwrap();
    let first = if before_proof {
        member
            .endpoint
            .monitor_transparency(
                original.checkpoint.clone(),
                vec![],
                original.lookup,
                direct(&original.checkpoint),
            )
            .await
            .unwrap();
        let known = member
            .endpoint
            .monitoring_inputs()
            .await
            .unwrap()
            .2
            .unwrap();
        assert_eq!(known.head(), original.checkpoint.head());
        pki.kt_entry(entry.clone()).checkpoint
    } else {
        original.checkpoint.clone()
    };
    let answer = pki.kt_answers();
    let checkpoints = AtomicUsize::new(0);
    let lookups = AtomicUsize::new(0);
    let service = service_fn(|request: Request<Incoming>| async {
        let (parts, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        let path = parts.uri.path();
        let (status, bytes) = match path {
            rtk_sdk::KT_CHECKPOINT_PATH => {
                checkpoints.fetch_add(1, SeqCst);
                answer(path, &body)
            }
            rtk_sdk::KT_LOOKUP_PATH => match lookups.fetch_add(1, SeqCst) {
                0 => {
                    assert_eq!(checkpoints.load(SeqCst), 1);
                    if !before_proof {
                        pki.kt_entry(entry.clone());
                    }
                    answer(path, &body)
                }
                2 => {
                    pki.kt_entry(entry.clone());
                    answer(path, &body)
                }
                _ => (503, Vec::new()),
            },
            "/v1/kt/consistency" if before_proof && lookups.load(SeqCst) == 0 => {
                assert_eq!(checkpoints.load(SeqCst), 1);
                pki.kt_entry(entry.clone());
                (200, pki.kt_consistency(original.checkpoint.head()))
            }
            "/v1/kt/consistency" if lookups.load(SeqCst) == 1 => {
                let from = if parts
                    .uri
                    .query()
                    .unwrap()
                    .starts_with(&format!("size={}&", first.head().size))
                {
                    first.head()
                } else {
                    original.checkpoint.head()
                };
                (200, pki.kt_consistency(from))
            }
            "/v1/kt/consistency" => (200, Vec::new()),
            _ => answer(path, &body),
        };
        Ok::<_, std::convert::Infallible>(
            http::Response::builder()
                .status(status)
                .body(Full::new(Bytes::from(bytes)))
                .unwrap(),
        )
    });
    let serve = async {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = tls.accept(tcp).await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await
                .unwrap();
        }
    };
    let check = async {
        let status = member
            .endpoint
            .refresh_transparency(&network, &broker, None)
            .await
            .unwrap();
        assert_eq!(status.state, MonitorState::Fresh);
        assert_eq!(checkpoints.load(SeqCst), 2);
        assert_eq!(lookups.load(SeqCst), 1);
        let head = member
            .endpoint
            .monitoring_inputs()
            .await
            .unwrap()
            .2
            .unwrap();
        assert_eq!(head.head().size, first.head().size + 1);
        assert!(
            member
                .endpoint
                .refresh_transparency(&network, &broker, None)
                .await
                .is_err()
        );
        assert_eq!(lookups.load(SeqCst), 2);
        assert_eq!(checkpoints.load(SeqCst), 3);
        assert_eq!(
            member.endpoint.transparency_status().await.unwrap().state,
            MonitorState::Stale
        );
        // Another append, this time without a valid extension proof. No
        // replacement checkpoint is requested and the prior anchor survives.
        assert!(
            member
                .endpoint
                .refresh_transparency(&network, &broker, None)
                .await
                .is_err()
        );
        assert_eq!(lookups.load(SeqCst), 3);
        assert_eq!(checkpoints.load(SeqCst), 4);
        assert_eq!(
            member
                .endpoint
                .monitoring_inputs()
                .await
                .unwrap()
                .2
                .unwrap()
                .head(),
            head.head()
        );
    };
    tokio::select! {
        () = serve => panic!("log stopped"),
        () = check => {}
    }
}

#[tokio::test]
async fn a_contact_with_no_shared_space_gets_the_signed_renewal() {
    use http_body_util::{BodyExt, Full};
    use hyper::{
        Request,
        body::{Bytes, Incoming},
        service::service_fn,
    };
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 19601, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 19602, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    clock.advance(DurationMs::from_days(31));
    let renewed = rtk_identity::CredentialRenewal::sign(
        &bob.facts.credential.statement,
        pki.authority_cert.renewed(&pki.root, pki.now()).unwrap(),
        &pki.authority,
        DurationMs::from_hours(48),
        pki.now(),
    )
    .unwrap();
    assert!(bob.endpoint.take_renewal(renewed.clone()).await.unwrap());
    let entry = bob.endpoint.kt_entry(None, 0).await.unwrap().unwrap();
    pki.kt_entry(entry);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca = rtk_testkit::TestCa::new();
    let source = rtk_sdk::KtSource {
        network: common::loopback_network(&ca, Arc::new(SystemClock), &[port]),
        broker: format!("https://127.0.0.1:{port}"),
    };
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let answer = pki.kt_answers();
    let service = service_fn(|request: Request<Incoming>| async {
        let (parts, body) = request.into_parts();
        let (status, bytes) = answer(parts.uri.path(), &body.collect().await.unwrap().to_bytes());
        Ok::<_, std::convert::Infallible>(
            http::Response::builder()
                .status(status)
                .body(Full::new(Bytes::from(bytes)))
                .unwrap(),
        )
    });
    let serve = async {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = tls.accept(tcp).await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await
                .unwrap();
        }
    };
    tokio::select! {
        () = serve => unreachable!(),
        result = alice.endpoint.keep_member_lookups(&source,&[]) => result.unwrap(),
    }
    let known = alice.endpoint.identity_facts(bob.principal).await.unwrap();
    assert_eq!(known.credential, renewed.credential);
    assert_eq!(known.authority, renewed.authority);
}
