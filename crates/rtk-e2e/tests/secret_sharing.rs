//! Secrets given to somebody else (PRD §7.11 "Import from another device", "Relaying a secret",
//! "Revoke and burn", §12.9, §4.7), through the members' daemons and a broker: a person's daemon
//! with the custodian process it supervises, and agents whose custodians are reached over mutually
//! authenticated TLS. Those run on this machine and say that they run on another, except where the
//! test is that they do not. The value
//! is planted as a canary and looked for in everything the endpoints and the broker store.
#![cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "../../rtkd-core/tests/support/member_daemon.rs"]
mod member_daemon;
#[path = "../examples/release-records.rs"]
mod release_records;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
mod support;
/// The member daemon names the shared world of the bridge suites; this suite has its own.
mod world {
    pub struct Base {
        pub world: super::deployment::Deployment,
        pub alice: super::sdk::Member,
        pub a: std::sync::Arc<rtk_sdk::BrokerClient>,
    }
}

/// Gifts that a member of two spaces carries out of the one they were made in.
#[path = "support/carried_secrets.rs"]
mod carried;
#[path = "support/secret_parties.rs"]
mod parties;

use parties::*;
use rtk_api::{dto::*, ops};
// The enrollment fixture installs the bridges' operations with these.
use rtk_bridges::{Platform, outbound::operation_descriptors};
use rtk_crypto::OsRng;
use rtk_custodian::protocol::GateCall;
use rtk_proto::{Payload, PrincipalKind};
use rtk_sdk::Compose;
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::{
    CustodianClass, DurationMs, EnforcementClass, HasOutcome, KeyCustody, Outcome, PrincipalId,
};
use rtkd_core::{
    custody::{CustodianPeer, RemoteCustodian},
    process::ProcessRole,
    supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
};
use std::{sync::Arc, time::Duration};

/// Change a byte of the sealed copy of `handle` that `party`'s daemon keeps until its first use.
async fn damage(party: &Party, space: rtk_types::SpaceId, handle: rtk_types::SecretHandleId) {
    let message = message_of(party, space, handle).await;
    let payload = party.endpoint().sealed_secret(message).await.unwrap();
    let sealed = &payload.envelopes[0].envelope.ciphertext;
    let file = party.state.path().join("secret-policies");
    let file = file.join(format!("{}.rce", handle.to_bare_string()));
    let mut record = std::fs::read(&file).unwrap();
    let mut found = 0;
    for at in 0..=record.len() - sealed.len() {
        if record[at..].starts_with(sealed) {
            record[at] ^= 1;
            found += 1;
        }
    }
    assert_eq!(found, 1, "the record holds one sealed copy");
    std::fs::write(&file, record).unwrap();
}

/// Whether confirming `proposal` now is refused.
async fn find_refused(
    person: &Party,
    phone: &sdk::Member,
    proposal: rtk_types::ProposalId,
) -> bool {
    let reply = person
        .daemon
        .call::<ops::ProposalGet>(&ProposalRequest { proposal })
        .await
        .reply;
    match reply {
        // The rotation went with the revocation: nothing is left to confirm.
        Reply::Reported { .. } => true,
        Reply::Completed { .. } => matches!(
            confirm(person, phone, proposal).await.1,
            Reply::Reported { .. }
        ),
    }
}

/// SEC-7.11-S2-RECIPIENT-GATE: a person's credential goes to nobody outside the space, to no agent
/// whose custodian its own user can read, and to none whose custodian only claims to run on
/// another machine; and that agent's daemon puts nothing into such a custodian's custody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_goes_to_no_recipient_whose_custody_does_not_allow_it() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let member = async |seed, kind| world.member(seed, kind, KeyCustody::PrincipalHeld).await;
    let own = rtk_testkit::private_tempdir().unwrap();
    let apart = rtk_testkit::private_tempdir().unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        own.path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let (_custodian, unplaced) = separate_custodian(apart.path(), false).await;
    let peer = CustodianPeer::Remote(Arc::new(unplaced));
    let mut person = Party::start(
        &world,
        member(9101, PrincipalKind::Human).await,
        Some(CustodianPeer::Local(role)),
    )
    .await;
    let mut remote = Party::start(
        &world,
        member(9102, PrincipalKind::Agent).await,
        Some(peer.clone()),
    )
    .await;
    // A user install's custodian: its device certifies the SC-3 it is.
    let mut shared = Party::start(&world, member(9103, PrincipalKind::Agent).await, None).await;
    shared
        .endpoint()
        .certify_custodian(
            rtk_crypto::X25519Secret::generate(&mut OsRng).public_key(),
            shared.endpoint().device_key(),
            Vec::new(),
            CustodianClass::Sc3,
            [3; 32],
        )
        .await
        .unwrap();
    for (left, right) in [(&person, &remote), (&person, &shared), (&remote, &shared)] {
        sdk::introduce(&left.member, &right.member).await;
    }
    let certified = async |party: &Party| {
        let entry = party.endpoint().kt_entry(None, 1).await.unwrap();
        entry.and_then(|entry| Some(entry.custodian_keys.first()?.custodian_class))
    };
    for party in [&person, &remote] {
        eventually("this device's custodian to be certified", || async {
            certified(party).await.is_some()
        })
        .await;
    }
    assert_eq!(
        certified(&remote).await,
        Some(CustodianClass::Sc3),
        "no more than was checked"
    );
    let space = team(&world, &person, &[&remote, &shared]).await;
    publish(&world, &mut [&mut person, &mut remote, &mut shared]).await;
    // Each agent's uses pass a gate, so nothing but its custody stands against it (§12.6).
    for party in [&remote, &shared] {
        let declared = world
            .pki
            .posture(party.endpoint(), 2, EnforcementClass::X1)
            .await;
        person.endpoint().record_posture(declared).await.unwrap();
    }
    confer(&person, &person, space, &["secret:create"]).await;

    for (recipient, outcome, what) in [
        (
            PrincipalId::from_bytes([99; 16]),
            Outcome::NotAdmitted,
            "outside the space",
        ),
        (
            shared.member.principal,
            Outcome::UnsupportedForRecipient,
            "a custodian its agent can read",
        ),
        (
            remote.member.principal,
            Outcome::UnsupportedForRecipient,
            "a custodian on the agent's own machine",
        ),
    ] {
        assert_eq!(
            put(&person, credential(space, 64, &[(recipient, 1)], &[]))
                .await
                .err(),
            Some(outcome),
            "{what}"
        );
    }
    // The refusal says what the creator can do instead, S1 or S3 in its own words.
    let metadata = credential(space, 64, &[(shared.member.principal, 1)], &[]);
    let refused = person
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: None,
            exchange: None,
            rotates: None,
        })
        .await
        .reply;
    let Reply::Reported {
        reason: Some(reason),
        ..
    } = refused
    else {
        panic!("the refusal is explained: {refused:?}")
    };
    for told in ["rtk secret forward", "Advisory, no bound"] {
        assert!(reason.contains(told), "{told}: {reason}");
    }
    // And who looks at the member sees it before giving it anything.
    let shown = person
        .daemon
        .call::<ops::SpaceGet>(&SpaceRequest { space })
        .await
        .reply;
    let Reply::Completed { result } = shown else {
        panic!("the space: {shown:?}")
    };
    let member = result
        .member_classes
        .iter()
        .find(|row| row.principal == shared.member.principal)
        .unwrap();
    assert_eq!(member.declared_custody, Some(CustodianClass::Sc3));
    assert_eq!(
        member.secret_custody.as_deref(),
        Some("secret custody: none")
    );
    assert!(
        !person.state.path().join("secret-policies").exists(),
        "a refused put leaves nothing behind"
    );

    // Whatever reaches the agent's daemon otherwise, nothing enters or is used in that custody.
    let refused = peer
        .gate(GateCall::RegisterCell {
            kind: rtk_custodian::CellKind::Execution,
            principal: remote.member.principal,
            key: remote.endpoint().device_key(),
            valid_until: remote.endpoint().now(),
            need_bits: 0,
        })
        .await
        .expect_err("no use is prepared there");
    assert_eq!(refused.outcome(), Outcome::UnsupportedForRecipient);
    assert!(
        refused.to_string().contains("runs on this machine"),
        "{refused}"
    );
    for party in [person, remote, shared] {
        party.stop().await;
    }
    supervisor.shutdown().await.unwrap();
}

/// The release signers' record for `rtkd` on an ordinary Linux install, as an update leaves it in
/// `state` (§25 F2).
fn proved(state: &std::path::Path, rtkd: &std::path::Path, desk: &release_records::Desk) {
    drop(rtk_kt::ReleaseChannel::open(state.join("release.db"), desk.trust().unwrap()).unwrap());
    let record = desk
        .conformance(rtk_sdk::installation::BuildConformance {
            sha256: rtk_crypto::sha256(&std::fs::read(rtkd).unwrap()),
            constructions: [rtk_custodian::CONFINEMENT.to_owned()].into(),
            cell_init: None,
            proof: [0; 32],
            issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
        })
        .unwrap();
    std::fs::write(
        state.join("conformance.rce"),
        rtk_codec::to_vec(&record).unwrap(),
    )
    .unwrap();
}

/// Have the daemon in `state` take in webhook events on `port`, under a certificate of `ca`. Returns
/// its key store.
fn listening(
    state: &std::path::Path,
    ca: &rtk_testkit::TestCa,
    port: u16,
) -> Arc<rtk_crypto::FileKeyStore> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let certificate = ca.issue_localhost();
    let (chain, key) = (state.join("tls.pem"), state.join("tls.key"));
    std::fs::write(&chain, certificate.cert_pem()).unwrap();
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&key)
        .unwrap()
        .write_all(certificate.key_pem().as_bytes())
        .unwrap();
    std::fs::write(
        state.join("daemon.toml"),
        format!(
            "[webhooks.ingest]\norigin = \"https://localhost:{port}\"\n[webhooks.ingest.listener]\nlisten = \"127.0.0.1:{port}\"\ncertificate = \"{}\"\nkey = \"{}\"\n",
            chain.display(),
            key.display()
        ),
    )
    .unwrap();
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let machine_key = rtk_crypto::MachineKey::load_or_create(&state.join("machine.key")).unwrap();
    let keys = rtk_crypto::FileKeyStore::create(
        &state.join("keys.rce"),
        rtk_crypto::Unlock::MachineKey(&machine_key),
        Default::default(),
        &machine,
    );
    Arc::new(keys.unwrap())
}

/// §17.5 "Linux, user install", §25 F2: two people with ordinary installs share a secret while the
/// recipient's agents are all confined. As soon as a program outside confinement acts as an agent
/// there, the class ends: what is held stays held and is not used, what was on its way waits, nobody
/// can send more, and a new custodian key brings the class back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_installs_share_a_secret_while_every_agent_is_confined() {
    use rtkd_core::custody::{ConfinedPeer, Separated};
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let desk_home = rtk_testkit::private_tempdir().unwrap();
    let desk = release_records::Desk::open(desk_home.path()).unwrap();
    let homes = [(); 2].map(|()| rtk_testkit::private_tempdir().unwrap());
    // The recipient's release came with the signers' record. The giver's custodian stands for one
    // that serves a bridge beside the recipient's daemon and goes by that daemon's word.
    proved(homes[1].path(), &rtkd, &desk);
    ConfinedPeer::agents_of(homes[0].path(), Some(homes[1].path())).unwrap();
    let mut supervisors = Vec::new();
    let mut roles = Vec::new();
    for home in &homes {
        let supervisor = Supervisor::start_in(
            SupervisorPlan::user(&rtkd),
            RestartPolicy {
                max_restarts: 0,
                start_timeout: Duration::from_secs(180),
                ..Default::default()
            },
            Arc::new(rtk_env::SystemClock),
            home.path().to_owned(),
        )
        .unwrap();
        let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
        role.wait_running().await.unwrap();
        supervisors.push(supervisor);
        roles.push(role);
    }
    let held = || KeyCustody::PrincipalHeld;
    let mut giver = world.member(9401, PrincipalKind::Human, held()).await;
    let phone = giver.link_device(&world.pki, 9402).await;
    let taker = world.member(9403, PrincipalKind::Human, held()).await;
    let mut a = Party::start(&world, giver, Some(CustodianPeer::Local(roles[0].clone()))).await;
    // The recipient's daemon also listens for what a service sends it.
    let (state, port) = (
        rtk_testkit::private_tempdir().unwrap(),
        rtk_testkit::free_port(),
    );
    let keys = listening(state.path(), &world.ca, port);
    let client = world.client(&taker).await;
    let mut b = Party::keyed(
        &world.pki,
        taker,
        client,
        state,
        Some(CustodianPeer::Local(roles[1].clone())),
        Some(keys),
    )
    .await;
    sdk::introduce(&a.member, &b.member).await;

    let context = b.daemon.context.clone();
    let runtime = context.endpoint.clone().unwrap();
    let bridge = {
        let peer = ConfinedPeer::open(roles[0].clone(), homes[0].path().to_owned(), true).unwrap();
        let (peer, own) = (Arc::new(peer), &a.daemon.context);
        let runtime = own.endpoint.clone().unwrap();
        drop(
            (*runtime)
                .clone()
                .with_custodian(Separated::Confined(peer.clone())),
        );
        peer.watch(runtime.clone(), own.agents.clone(), own.config.clone())
            .await;
        assert!(own.lifecycle.confinement.set(peer).is_ok());
        runtime
    };
    let confined =
        Arc::new(ConfinedPeer::open(roles[1].clone(), homes[1].path().to_owned(), false).unwrap());
    drop(
        (*runtime)
            .clone()
            .with_custodian(Separated::Confined(confined.clone())),
    );
    confined
        .watch(
            runtime.clone(),
            context.agents.clone(),
            context.config.clone(),
        )
        .await;
    assert!(context.lifecycle.confinement.set(confined).is_ok());
    let class = async || context.current_classes().await;
    let first = class().await;
    assert_eq!(first.custodian, CustodianClass::Sc3, "nothing is published");

    let space = team(&world, &a, &[&b]).await;
    // Certify, publish, and read the entry back, as the daemon's maintenance does.
    let stated = async |a: &mut Party, b: &mut Party| {
        for _ in 0..2 {
            // The recipient's daemon first: the bridge asks what it says of the agents.
            for runtime in [&runtime, &bridge] {
                rtkd_core::identity::maintain(runtime).await.unwrap();
            }
            publish(&world, &mut [a, b]).await;
        }
        let entry = b.endpoint().kt_entry(None, 1).await.unwrap().unwrap();
        entry.custodian_keys[0].custodian_class
    };
    assert_eq!(stated(&mut a, &mut b).await, CustodianClass::Sc2);
    let now = class().await;
    assert_eq!(now.custodian, CustodianClass::Sc2, "{now:?}");
    assert_eq!(
        now.construction_id.as_deref(),
        Some(rtk_custodian::CONFINEMENT)
    );
    let bridged = a.daemon.context.current_classes().await.custodian;
    assert_eq!(bridged, CustodianClass::Sc2);
    for party in [&a, &b] {
        let posture = world
            .pki
            .posture(party.endpoint(), 3, EnforcementClass::X1)
            .await;
        for reader in [&a, &b] {
            let read = reader.endpoint().record_posture(posture.clone());
            read.await.unwrap();
        }
    }
    let posture = phone.endpoint.posture(phone.device).await.unwrap().unwrap();
    b.endpoint().record_posture(posture).await.unwrap();
    confer(&a, &a, space, &["secret:create", "secret:share"]).await;
    confer(&a, &b, space, &["secret:use", "webhook:register:ingest"]).await;
    let (solo, _) = runtime.ensure_solo().await.unwrap();
    runtime.publish_space(solo).await.unwrap();
    let worker = rtkd_core::webhooks::WebhookWorker::start(
        context.clone(),
        context.custodian.clone().unwrap(),
    );

    let to = b.member.principal;
    let given = async |a: &Party| {
        let mut key = [0; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut key);
        let value = ["whsec", "_", &data_encoding::BASE64.encode(&key)].concat();
        let mut metadata = credential(space, value.len(), &[(to, 3)], &[]);
        metadata["kind"] = "mac-key".into();
        metadata["policy"]["contained_uses"] = serde_json::json!([]);
        metadata["policy"]["bound_uses"] = serde_json::json!([{
            "adapter": "webhook-verify",
            "operation": "verify",
            "parameters": {
                "msg_id": {"kind": "text", "max_bytes": 512},
                "timestamp": {"kind": "integer", "min": 0, "max": 17_179_869_184_u64},
                "signature": {"kind": "text", "max_bytes": 2048},
            },
            "charged": false,
            "twin": null,
            "destination": {
                "kind": "origin", "origin": "https://hooks.example", "method": null,
                "path_prefix": null,
            },
            "rate": {"uses": 1000, "per": 60_000},
        }]);
        let plan = replace(a, metadata, None).await?;
        Ok::<_, Outcome>((give(a, &phone, plan, value.as_bytes()).await, key))
    };
    // What a run of `class` learns when it has a signature with `key` judged.
    let judged = async |class, id: u8, handle, key: &[u8]| {
        let now = b.endpoint().now();
        let sent = now.as_millis() / 1000;
        let body = b"built";
        let signed = [format!("event-1.{sent}.").as_bytes(), body].concat();
        let signature = data_encoding::BASE64.encode(&rtk_crypto::hmac_sha256(key, &signed));
        let request = rtk_api::Request::SecretUse(SecretUseRequest {
            space,
            handle,
            request: rtk_types::RequestId::from_bytes([id; 16]),
            use_name: "bound:webhook-verify:verify".into(),
            args: serde_json::json!({
                "parameters": {
                    "msg_id": "event-1",
                    "timestamp": sent,
                    "signature": format!("v1,{signature}"),
                },
                "content_base64": data_encoding::BASE64.encode(body),
            }),
            deadline: now.saturating_add(DurationMs::from_mins(3)),
        });
        let answer = context.dispatch_as_run_at(class, request).await;
        answer
            .map(|answer| answer["output"]["valid"].clone())
            .map_err(|error| error.outcome())
    };
    let within = rtk_adapters::activation::RunClass {
        enforcement: EnforcementClass::X2,
        custodian: CustodianClass::Sc2,
    };
    let (handle, key) = given(&a).await.unwrap();
    eventually("the ordinary install's custody", || async {
        b.remaining(handle).await == Some(3)
    })
    .await;
    // An agent that the launcher confined has it used, in a cell of its own, to the end.
    assert_eq!(judged(within, 90, handle, &key).await, Ok(true.into()));
    assert_eq!(judged(within, 91, handle, &[7; 32]).await, Ok(false.into()));
    assert_eq!(b.remaining(handle).await, Some(1));

    // A webhook whose sender shares its secret: the daemon itself has each event judged, under the
    // class that the whole install has.
    let (hook, hook_key) = given(&a).await.unwrap();
    eventually("the webhook's secret in custody", || async {
        b.remaining(hook).await == Some(3)
    })
    .await;
    let register = async || {
        let request = WebhookRegisterRequest {
            space,
            kind: WebhookKind::Ingest,
            sink_url: None,
            device: None,
            selector: None,
            expiry: None,
            scope: ExternalEffectScope::Notify,
            stance: WebhookStance::E3AtMostOnce,
            signing: WebhookSigning::Ed25519,
            operator: None,
            infrastructure: None,
            signing_handle: None,
            include: Vec::new(),
            ingest: Some(IngestProfile {
                profile: "rtk.cap.webhook.ingest.standard-webhooks-v1/1"
                    .parse()
                    .unwrap(),
                placement: IngestPlacement::I1,
                verification_handle: Some(hook),
                key: None,
                domain: "localhost".into(),
                sender: None,
            }),
            approval: None,
            age_recipient: None,
        };
        b.daemon.call::<ops::WebhookRegister>(&request).await.reply
    };
    let registered = register().await;
    let Reply::Completed { result: registered } = registered else {
        panic!("{registered:?}")
    };
    let url = registered.callback_url.unwrap();
    eventually("the listener for events", || async {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
    let event = |id: &str, key: &[u8], text: &str| {
        let sent = b.endpoint().now().as_millis() / 1000;
        let body = serde_json::json!({"type": "alarm", "text": text}).to_string();
        let mac = rtk_crypto::hmac_sha256(key, format!("{id}.{sent}.{body}").as_bytes());
        let mut headers = http::HeaderMap::new();
        for (name, value) in [
            ("webhook-id", id.to_owned()),
            ("webhook-timestamp", sent.to_string()),
            (
                "webhook-signature",
                format!("v1,{}", data_encoding::BASE64.encode(&mac)),
            ),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        rtk_testkit::provider::Callback {
            headers,
            body: body.into_bytes(),
        }
    };
    let alarm = event("evt-1", &hook_key, "the freezer is warm");
    assert_eq!(alarm.deliver(&world.ca, &url).await, 200);
    let forged = event("evt-2", &[7; 32], "not from them");
    assert_eq!(forged.deliver(&world.ca, &url).await, 401);
    let taken_in = async || {
        let mut events = Vec::new();
        for row in a.endpoint().history(space).await.unwrap() {
            if row.kind == rtk_types::Kind::External
                && let Ok(view) = a.endpoint().bridge_message(row.message).await
                && let Payload::External(external) = view.payload
            {
                events.push(String::from_utf8_lossy(&external.content).into_owned());
            }
        }
        events
    };
    eventually("the event in the space", || async {
        !taken_in().await.is_empty()
    })
    .await;
    let events = taken_in().await;
    assert_eq!(events.len(), 1);
    assert!(events[0].contains("the freezer is warm"), "{events:?}");

    // Somebody starts an agent of this account without the launcher.
    let class_of_run = rtk_adapters::activation::RunClass::UNCONFINED;
    let list = rtk_api::Request::SpaceList(Default::default());
    context
        .dispatch_as_run_at(class_of_run, list)
        .await
        .unwrap();
    let ended = class().await;
    assert_eq!(ended.custodian, CustodianClass::Sc3);
    let reason = ended.s2_guidance.unwrap();
    assert!(reason.contains("rtk custodian rotate"), "{reason}");
    let bridged = a.daemon.context.current_classes().await.custodian;
    assert_eq!(
        bridged,
        CustodianClass::Sc3,
        "the bridge's key lies as open"
    );
    assert_eq!(b.remaining(handle).await, Some(1), "it stays in custody");
    assert_eq!(
        judged(class_of_run, 92, handle, &key).await,
        Err(Outcome::UnsupportedForRecipient)
    );
    assert_eq!(judged(within, 93, handle, &key).await, Ok(true.into()));
    // The daemon's own uses end with the class, and no other webhook of the kind is let in.
    let unjudged = event("evt-3", &hook_key, "it melts");
    assert_ne!(unjudged.deliver(&world.ca, &url).await, 200);
    let refused = register().await;
    assert!(
        matches!(
            refused,
            Reply::Reported {
                outcome: Outcome::UnsupportedForRecipient,
                ..
            }
        ),
        "{refused:?}"
    );
    // KT still says SC-2 to the giver, so this one is sealed. It is not taken in.
    let (late, _) = given(&a).await.unwrap();
    eventually("the late gift to arrive", || async {
        !b.endpoint().received_secrets().await.unwrap().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(b.remaining(late).await, None);
    assert!(!b.endpoint().received_secrets().await.unwrap().is_empty());
    assert_eq!(stated(&mut a, &mut b).await, CustodianClass::Sc3);
    let refused = given(&a).await.map(|(handle, _)| handle);
    assert_eq!(refused, Err(Outcome::UnsupportedForRecipient));

    // The key it could have read is worth nothing any more.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let peer = context.custodian.clone().unwrap();
    peer.rotate(&runtime, Vec::new()).await.unwrap();
    assert_eq!(stated(&mut a, &mut b).await, CustodianClass::Sc2);
    assert_eq!(class().await.custodian, CustodianClass::Sc2);
    eventually("the late gift, sealed again to the new key", || async {
        b.remaining(late).await == Some(3)
    })
    .await;
    assert_eq!(b.remaining(handle).await, Some(0));
    worker.shutdown().await;
    for party in [a, b] {
        party.stop().await;
    }
    for supervisor in supervisors {
        supervisor.shutdown().await.unwrap();
    }
}

/// Hold the next caller that comes to `point` while `call` runs into it. What is returned lets it
/// go on.
async fn held_at<T: std::fmt::Debug>(
    point: &'static str,
    call: &mut (impl Future<Output = T> + Unpin),
) -> tokio::sync::oneshot::Sender<()> {
    let (entered, there) = tokio::sync::oneshot::channel();
    let (go, held) = tokio::sync::oneshot::channel::<()>();
    rtk_env::failpoints::pause_once(point, async move {
        let _ = entered.send(());
        let _ = held.await;
    });
    tokio::select! {
        early = call => panic!("nothing waited at {point}: {early:?}"),
        entered = there => entered.unwrap(),
    }
    go
}

/// §7.11, §12.9, §23.4: a recipient's yes stands on its consent manifest. Where that mechanism is
/// withdrawn after the yes and before the value is sealed, nothing is sealed to somebody else's
/// device: not by an activated import, not by an exchange, whose issuer is then not asked, and not
/// by a relay, of which no use moves. A value that was sealed before stays here.
#[test]
fn nothing_is_sealed_to_somebody_whose_yes_was_withdrawn_meanwhile() {
    on_a_large_stack(withdrawn_meanwhile);
}

async fn withdrawn_meanwhile() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let held = || KeyCustody::PrincipalHeld;
    let mut human = world.member(9401, PrincipalKind::Human, held()).await;
    let phone = human.link_device(&world.pki, 9402).await;
    let homes = [(); 3].map(|()| rtk_testkit::private_tempdir().unwrap());
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        homes[0].path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let (b_custodian, b_peer) = separate_custodian(homes[1].path(), true).await;
    let (_d_custodian, d_peer) = separate_custodian(homes[2].path(), true).await;
    let apart = |remote: RemoteCustodian| CustodianPeer::Remote(Arc::new(remote.assume_vouched()));
    let mut person = Party::start(&world, human, Some(CustodianPeer::Local(role))).await;
    let agent = |seed| world.member(seed, PrincipalKind::Agent, held());
    let mut b = Party::start(&world, agent(9403).await, Some(apart(b_peer))).await;
    let mut d = Party::start(&world, agent(9404).await, Some(apart(d_peer))).await;
    for (left, right) in [(&person, &b), (&person, &d), (&b, &d)] {
        sdk::introduce(&left.member, &right.member).await;
    }
    for party in [&person, &b, &d] {
        eventually("this device's custodian to be certified", || async {
            let entry = party.endpoint().kt_entry(None, 1).await.unwrap();
            entry.is_some_and(|entry| !entry.custodian_keys.is_empty())
        })
        .await;
    }
    // The relayer opened the space: only who holds it from its first message can prove how many
    // uses of a counted secret are left.
    let space = team(&world, &b, &[&person, &d]).await;
    publish(&world, &mut [&mut person, &mut b, &mut d]).await;
    let mut declared = vec![phone.endpoint.posture(phone.device).await.unwrap().unwrap()];
    for party in [&b, &d] {
        let x1 = EnforcementClass::X1;
        declared.push(world.pki.posture(party.endpoint(), 2, x1).await);
    }
    for reader in [&person, &b, &d] {
        for posture in &declared {
            let endpoint = reader.endpoint();
            endpoint.record_posture(posture.clone()).await.unwrap();
        }
    }
    confer(&b, &person, space, &["secret:create", "secret:share"]).await;
    b_custodian
        .pin_feed(b.endpoint().sequencer_key(space).await.unwrap())
        .unwrap();
    confer(&b, &b, space, &["secret:use", "secret:share"]).await;
    let who = |party: &Party| party.member.principal;
    let value = || Canary::generate(&mut OsRng).value().to_vec();

    // One gift that its holder passes on in parts, and one whose uses the space counts.
    let to_pass = credential(space, VALUE_LEN, &[(who(&b), 8)], &[who(&d)]);
    let mut counted = to_pass.clone();
    counted["policy"]["budget"] = serde_json::json!({"mode": "sequenced", "uses": 8});
    let plan = put(&person, to_pass).await.unwrap();
    let passed = give(&person, &phone, plan, &value()).await;
    let plan = put(&person, counted).await.unwrap();
    let counted = give(&person, &phone, plan, &value()).await;
    eventually("the relayer holds both gifts", || async {
        // What is left of the counted one stands in the space, not in its handle.
        b.remaining(passed).await == Some(8) && b_custodian.explain(counted).await.is_ok()
    })
    .await;
    // An import and an exchange that wait for the person.
    let mut metadata = credential(space, VALUE_LEN, &[(who(&b), 4)], &[]);
    let import = put(&person, metadata.clone()).await.unwrap();
    staged(&import, &value()).await;
    let sealed = put(&person, metadata.clone()).await.unwrap();
    staged(&sealed, &value()).await;
    metadata["origin"] = "exchange".into();
    let reply = person
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: None,
            exchange: Some(SecretExchangeInput {
                token_url: "https://localhost:9/oauth/token".into(),
                client_id: "client".into(),
                redirect_uri: "https://localhost/callback".into(),
                settlement_url: None,
            }),
            rotates: None,
        })
        .await
        .reply;
    let Reply::Completed {
        result: SecretPutResult::Handoff(exchange),
    } = reply
    else {
        panic!("{reply:?}")
    };
    staged(&exchange, &value()).await;

    // Each gets its yes and is held at a wait that lies between the yes and the sealing. The relay
    // and the import wait for the proof of whose key the recipient's is, and the relay for the
    // authority feed after that.
    const AGREED: &str = "secret.recipient.agreed";
    let mut relay = Box::pin(b.relay(passed, who(&d), 3, 21));
    let relay_goes = held_at(AGREED, &mut relay).await;
    // The counted relay waits for the space to sequence the reservation of its uses.
    let mut reserved = Box::pin(b.relay(counted, who(&d), 3, 22));
    let reserved_goes = held_at("secret.relay.reserved", &mut reserved).await;
    let mut import = Box::pin(confirm(&person, &phone, import.proposal.unwrap()));
    let import_goes = held_at(AGREED, &mut import).await;
    // This one is sealed and has only to go out.
    let mut sealed = Box::pin(confirm(&person, &phone, sealed.proposal.unwrap()));
    let sealed_goes = held_at("secret.sealed", &mut sealed).await;
    // The exchange waits for the space to sequence its request and its claim.
    let mut exchange = Box::pin(confirm(&person, &phone, exchange.proposal.unwrap()));
    let exchange_goes = held_at("secret.exchange.claimed", &mut exchange).await;
    for party in [&person, &b] {
        party.member.withdraw_manifest(&world.pki).await;
    }
    for go in [
        relay_goes,
        reserved_goes,
        import_goes,
        sealed_goes,
        exchange_goes,
    ] {
        go.send(()).unwrap();
    }
    let (relay, reserved, import, sealed, exchange) =
        tokio::join!(relay, reserved, import, sealed, exchange);
    let outcomes = [relay.map(drop), reserved.map(drop)]
        .into_iter()
        .chain([import.1, sealed.1, exchange.1].map(|reply| match reply {
            Reply::Completed { .. } => Ok(()),
            Reply::Reported { outcome, .. } => Err(outcome),
        }))
        .collect::<Vec<_>>();
    let refused = Err(Outcome::CapabilityWithdrawn {
        id: "consent.manifest".parse().unwrap(),
    });
    assert_eq!(
        outcomes,
        vec![refused; 5],
        "a relay, a relay with its uses reserved, an import, one sealed before and an exchange"
    );
    assert_eq!(b.remaining(passed).await, Some(8), "no use moved");
    for party in [person, b, d] {
        party.stop().await;
    }
    supervisor.shutdown().await.unwrap();
}

/// SEC-7.11-IMPORT-FROM-DEVICE, SEC-7.11-REVOKE-BURN, SEC-7.11-S2-RECIPIENT-GATE: a person gives
/// two agents a credential none of their machines sees; each has exactly its slice, also when
/// recording it is cut off. Another member's copy, revocation and burn change nothing. A rotation
/// ends the value for whoever it leaves out, and the person's burn and revocation end it for
/// everybody, also one asked for while the broker was out of reach and carried out after a restart.
/// Leaving the space ends the rest, and the value is in nothing an endpoint or the broker stored.
#[test]
fn what_a_person_gives_agents_ends_for_each_of_them_when_it_is_taken_back() {
    on_a_large_stack(giving_and_ending);
}

/// The nested member daemons and brokers need the same debug stack as the partner custody
/// journey, including on the test thread.
fn on_a_large_stack<F: Future<Output = ()>>(journey: impl FnOnce() -> F + Send + 'static) {
    const STACK: usize = 16 * 1024 * 1024;
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(journey())
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

async fn giving_and_ending() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let agent = async |seed| {
        world
            .member(seed, PrincipalKind::Agent, KeyCustody::PrincipalHeld)
            .await
    };
    let mut human = world
        .member(9101, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    let phone = human.link_device(&world.pki, 9102).await;
    let homes: Vec<_> = (0..4)
        .map(|_| rtk_testkit::private_tempdir().unwrap())
        .collect();
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        homes[0].path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let (b_custodian, b_peer) = separate_custodian(homes[1].path(), true).await;
    let (c_custodian, c_peer, mut c_serving) = served_custodian(homes[2].path(), true).await;
    let (d_custodian, d_peer) = separate_custodian(homes[3].path(), true).await;
    let apart = |remote: RemoteCustodian| CustodianPeer::Remote(Arc::new(remote.assume_vouched()));
    let person_peer = CustodianPeer::Local(role);
    let mut person = Party::start(&world, human, Some(person_peer.clone())).await;
    let mut b = Party::start(&world, agent(9103).await, Some(apart(b_peer))).await;
    let mut c = Party::start(&world, agent(9104).await, Some(apart(c_peer))).await;
    let mut d = Party::start(&world, agent(9105).await, Some(apart(d_peer))).await;
    for (left, right) in [
        (&person, &b),
        (&person, &c),
        (&person, &d),
        (&b, &c),
        (&b, &d),
        (&c, &d),
    ] {
        sdk::introduce(&left.member, &right.member).await;
    }
    for party in [&person, &b, &c, &d] {
        eventually("this device's custodian to be certified", || async {
            party
                .endpoint()
                .kt_entry(None, 1)
                .await
                .unwrap()
                .is_some_and(|entry| !entry.custodian_keys.is_empty())
        })
        .await;
    }
    let space = team(&world, &person, &[&b, &c, &d]).await;
    publish(&world, &mut [&mut person, &mut b, &mut c, &mut d]).await;
    // What each agent's device declares of itself: its agents' uses pass a gate (§12.6).
    for party in [&b, &c, &d] {
        let declared = world
            .pki
            .posture(party.endpoint(), 2, EnforcementClass::X1)
            .await;
        for reader in [&person, &b, &c, &d] {
            reader
                .endpoint()
                .record_posture(declared.clone())
                .await
                .unwrap();
        }
    }
    for party in [&person, &b, &c, &d] {
        // The person's other device, whose declaration says agents cannot reach it.
        party
            .endpoint()
            .record_posture(phone.endpoint.posture(phone.device).await.unwrap().unwrap())
            .await
            .unwrap();
    }
    confer(&person, &person, space, &["secret:create", "secret:share"]).await;
    // Exercise the remote carrier against the real sequencer.
    b_custodian
        .pin_feed(b.endpoint().sequencer_key(space).await.unwrap())
        .unwrap();
    confer(&person, &b, space, &["secret:use", "secret:share"]).await;
    confer(&person, &c, space, &["secret:use"]).await;
    let who = |party: &Party| party.member.principal;

    // Each secret has a value of its own: a custodian takes one it knows for the secret it has.
    let planted = std::sync::Mutex::new(Vec::new());
    let fresh = || {
        let canary = Canary::generate(&mut OsRng);
        let value = canary.value().to_vec();
        planted.lock().unwrap().push(canary);
        value
    };
    let given = async |person: &Party, recipients: &[(PrincipalId, u64)], rotates| {
        let metadata = credential(space, VALUE_LEN, recipients, &[]);
        let plan = replace(person, metadata, rotates).await.unwrap();
        give(person, &phone, plan, &fresh()).await
    };

    // ---- Two recipients, each with its own slice (§7.11 "Budgets") ----
    // The first try of each to record what its custodian just took fails, as a full disk or a
    // crash would make it.
    const RECORD: &str = "secret.received.accepted";
    rtk_env::failpoints::set(RECORD, rtk_env::failpoints::Action::Error);
    let handle = given(&person, &[(who(&b), 10), (who(&c), 5)], None).await;
    eventually("both agents' custody", || async {
        b.remaining(handle).await == Some(10) && c.remaining(handle).await == Some(5)
    })
    .await;
    rtk_env::failpoints::remove(RECORD);
    eventually("the cut-off acceptances to be finished", || async {
        b.endpoint().received_secrets().await.unwrap().is_empty()
            && c.endpoint().received_secrets().await.unwrap().is_empty()
    })
    .await;
    // A fresh session uses the same briefing as activation. Only the recipient
    // record exists here, and the class comes from the accepted policy.
    let hook = b
        .daemon
        .call::<ops::InboxHook>(&InboxHookRequest {
            event: HookEvent::SessionStart,
            stop_hook_active: false,
        })
        .await;
    let Reply::Completed { result } = hook.reply else {
        panic!("recipient session did not start");
    };
    let briefing = result.briefing.expect("unread gift");
    assert!(briefing.contains(&handle.to_string()), "{briefing}");
    assert!(briefing.contains("contained-0 (MRA-4)"), "{briefing}");
    assert!(!briefing.contains("no use known here"), "{briefing}");
    assert_eq!(
        person.remaining(handle).await,
        None,
        "the person keeps no use of it"
    );
    assert_eq!(
        b.relay(handle, who(&d), 1, 1).await,
        Err(Outcome::PolicyDenied),
        "a gift with no relay policy stays put"
    );

    // Read a complete page over both real transports. A concurrent daemon
    // refresh may consume the challenge first.
    let remote = b.daemon.context.custodian.as_ref().unwrap();
    eventually(
        "the custodian to verify the broker's complete page",
        || async {
            use rtk_custodian::protocol::GateAnswer;
            let GateAnswer::Feed(query) = remote.gate(GateCall::Feed { handle }).await.unwrap()
            else {
                return false;
            };
            let page = b.client.custodian_feed(query).await.unwrap();
            matches!(
                remote
                    .gate(GateCall::ApplyFeed {
                        handle,
                        snapshot: page.snapshot,
                        openings: page.openings,
                        admission: page.admission
                    })
                    .await
                    .unwrap(),
                GateAnswer::Done
            )
        },
    )
    .await;

    // A run borrows the very principal that holds secret:create and
    // authored this message. None of its requests can end the gift.
    let message = message_of(&person, space, handle).await;

    // §21.2: what the recipient's agent is shown of the gift, by every way that shows it. The
    // values are looked for in it below, once all of them are known.
    let mut seen_by_agent = vec![briefing];
    let read = MessageRequest { message };
    let read = b.daemon.call::<ops::MessageRead>(&read).await.reply;
    assert!(matches!(read, Reply::Completed { .. }), "{read:?}");
    seen_by_agent.push(serde_json::to_string(&read).unwrap());
    let page = PageRequest {
        space: Some(space),
        cursor: None,
        limit: 16,
    };
    let list = b.daemon.call::<ops::SecretList>(&page).await.reply;
    assert!(matches!(list, Reply::Completed { .. }), "{list:?}");
    seen_by_agent.push(serde_json::to_string(&list).unwrap());
    let get = SecretRequest { handle };
    let get = b.daemon.call::<ops::SecretGet>(&get).await.reply;
    assert!(matches!(get, Reply::Completed { .. }), "{get:?}");
    seen_by_agent.push(serde_json::to_string(&get).unwrap());
    let explain = ExplainRequest {
        target: ExplainTarget::Secret(handle),
        diagram: true,
    };
    let explain = b.daemon.call::<ops::Explain>(&explain).await.reply;
    assert!(matches!(explain, Reply::Completed { .. }), "{explain:?}");
    seen_by_agent.push(serde_json::to_string(&explain).unwrap());
    // Each of them does name the gift, some in its canonical bytes: the same search finds that.
    let name = [handle.to_string().into_bytes(), handle.as_bytes().to_vec()];
    let name = CanaryScanner::new(name.map(|form| Canary::new(form).unwrap())).unwrap();
    for answer in &seen_by_agent {
        assert!(!name.scan(answer.as_bytes()).is_empty(), "{answer}");
    }
    let rotation = SecretPutRequest {
        mint: None,
        source: Default::default(),
        metadata: serde_json::from_value(credential(
            space,
            VALUE_LEN,
            &[(who(&b), 10), (who(&c), 5)],
            &[],
        ))
        .unwrap(),
        generate: None,
        exchange: None,
        rotates: Some(handle),
    };
    for request in [
        rtk_api::Request::SecretRevoke(SecretRequest { handle }),
        rtk_api::Request::SecretPut(rotation),
        rtk_api::Request::Burn(BurnRequest {
            message,
            preserve_for_report: Some(false),
        }),
        rtk_api::Request::SpaceRemove(RemoveRequest {
            space,
            principal: who(&person),
            since: None,
            device: None,
        }),
        rtk_api::Request::DeviceRevoke(DeviceRequest {
            device: person.daemon.context.endpoint.as_ref().unwrap().device(),
        }),
        rtk_api::Request::CustodianRotate(CustodianKeyRequest { replace: None }),
        rtk_api::Request::SpaceLeave(SpaceLeaveRequest {
            space,
            leave_unadministered: true,
        }),
    ] {
        let operation = request.operation();
        let result = person.daemon.context.dispatch_as_run(request).await;
        assert!(
            matches!(result, Err(ref error) if error.outcome() == Outcome::PolicyDenied),
            "{operation:?} must be refused at dispatch, and it answered {result:?}"
        );
    }
    assert_eq!(message_of(&person, space, handle).await, message);

    // The creator and both recipients see the grants. The fourth member sees
    // the later secret message and has therefore caught up through those controls.
    let grants = async |party: &Party| {
        let mut seen = Vec::new();
        for row in party.endpoint().history(space).await.unwrap() {
            if let Ok(envelope) = party.endpoint().body(row.message).await
                && let Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
                    envelope.payload
                && name == "rtk.secret.use-ledger/1"
            {
                let entry: rtk_proto::Signed<rtk_custodian::UseLedgerEntry> =
                    rtk_codec::from_slice(&body).unwrap();
                if entry.statement.handle == handle
                    && entry.statement.event == rtk_custodian::LedgerEvent::Grant
                {
                    let scope = entry.statement.scope.unwrap();
                    seen.push((scope.generation.0, scope.grantee.unwrap()));
                }
            }
        }
        seen.sort();
        seen
    };
    let mut expected = vec![(1, who(&b)), (1, who(&c))];
    expected.sort();
    for party in [&person, &b, &c] {
        assert_eq!(grants(party).await, expected);
    }
    let first = message_of(&c, space, handle).await;
    eventually("the fourth member to see the following message", || async {
        d.endpoint().sealed_secret(first).await.is_ok()
    })
    .await;
    assert!(grants(&d).await.is_empty());

    // ---- What another member posts, revokes and burns changes nothing for whoever holds it ----
    let copy = d
        .endpoint()
        .send(Compose::new(
            space,
            d.endpoint().space_info(space).await.unwrap().main_thread,
            Payload::Secret(d.endpoint().sealed_secret(first).await.unwrap()),
        ))
        .await
        .unwrap();
    d.client.wait_accepted(copy, sdk::WAIT).await.unwrap();
    let copy = d.endpoint().sent_ref(copy).await.unwrap();
    burn(&d, copy).await;
    d.client.revoke_secret(space, handle, None).await.unwrap();
    // The next secret arrives after all that, so all that was read.
    let revoked = given(&person, &[(who(&c), 3)], None).await;
    let left = given(&person, &[(who(&c), 3)], None).await;
    eventually("the next two secrets", || async {
        c.remaining(revoked).await == Some(3) && c.remaining(left).await == Some(3)
    })
    .await;
    for custodian in [&b_custodian, &c_custodian] {
        let held = custodian.explain(handle).await.unwrap();
        assert!(!held.burned && !held.revoked, "somebody else ended it");
    }

    // ---- What arrives while a custodian's program is updated waits for its new statement ----
    let c_custodian = c_serving.update(c_custodian).await;
    let during = given(&person, &[(who(&c), 3)], None).await;
    eventually("the new statement at the daemon", || async {
        c.daemon.context.current_classes().await.custodian == CustodianClass::Sc3
    })
    .await;
    assert_eq!(c.remaining(during).await, None, "SC-1 is not in force");
    let Some(CustodianPeer::Remote(peer)) = &c.daemon.context.custodian else {
        panic!("a remote custodian");
    };
    peer.assume_published();
    eventually("the secret once the statement is published", || async {
        c.remaining(during).await == Some(3)
    })
    .await;

    let before = backup(homes[2].path());

    // ---- A rotation ends the value for whoever it leaves out (§7.11 "rotate") ----
    assert_eq!(given(&person, &[(who(&b), 7)], Some(handle)).await, handle);
    eventually("the next generation at the agent it goes to", || async {
        b.remaining(handle).await == Some(7)
    })
    .await;
    eventually("the end of the value at the agent left out", || async {
        c_custodian.explain(handle).await.unwrap().burned
    })
    .await;
    assert!(
        !c_custodian.explain(handle).await.unwrap().revoked,
        "a later generation may still come"
    );

    let next = message_of(&b, space, handle).await;
    eventually("the old recipient to see the rotation", || async {
        c.endpoint().sealed_secret(next).await.is_ok()
    })
    .await;
    assert_eq!(
        grants(&c).await,
        expected,
        "the new grant is for the new audience"
    );
    expected.push((2, who(&b)));
    assert_eq!(grants(&b).await, expected);
    assert_eq!(grants(&person).await, expected);

    // §7.11, §8.5. Cut either side of the server's burn commit. A refusal
    // must leave both copies live. A lost answer must converge via the journal.
    let cut = given(&person, &[(who(&b), 3)], None).await;
    eventually("the burn test secret", || async {
        b.remaining(cut).await == Some(3)
    })
    .await;
    let message = message_of(&person, space, cut).await;
    let gift = person
        .endpoint()
        .secret_given(cut)
        .await
        .unwrap()
        .unwrap()
        .gift;
    let interrupted = async |point: &'static str| {
        rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        let answer = person
            .daemon
            .call::<ops::Burn>(&BurnRequest {
                message,
                preserve_for_report: Some(false),
            })
            .await;
        rtk_env::failpoints::remove(point);
        assert!(matches!(answer.reply, Reply::Reported { .. }));
    };
    interrupted("broker.before_explicit_burn").await;
    assert!(person.endpoint().sealed_secret(message).await.is_ok());
    assert!(!matches!(
        person.endpoint().secret_standing(gift).await.unwrap(),
        rtk_sdk::SecretStanding::Ended(_)
    ));
    assert_eq!(b.remaining(cut).await, Some(3));
    interrupted("broker.after_explicit_burn").await;
    eventually(
        "the journal to end the gift despite the lost answer",
        || async {
            b_custodian.explain(cut).await.unwrap().burned
                && matches!(
                    person.endpoint().secret_standing(gift).await.unwrap(),
                    rtk_sdk::SecretStanding::Ended(rtk_sdk::SecretEnd::Revoked { burned: true })
                )
        },
    )
    .await;
    assert_eq!(
        b_custodian
            .ledger(cut, 0)
            .await
            .unwrap()
            .iter()
            .filter(|entry| matches!(
                entry.statement.event,
                rtk_custodian::LedgerEvent::Burn | rtk_custodian::LedgerEvent::Rotation
            ))
            .count(),
        1
    );

    // ---- The person's burn and revocation end it everywhere (§7.11 "Revoke and burn") ----
    burn_by_daemon(&person, message_of(&person, space, handle).await).await;
    let ended = async |custodian: &rtk_custodian::Custodian, handle| {
        custodian.explain(handle).await.unwrap().revoked
    };
    eventually("the person's burn", || async {
        let held = b_custodian.explain(handle).await.unwrap();
        held.burned || held.revoked
    })
    .await;
    let first_end = person.client.revoke_secret(space, cut, None).await.unwrap();
    assert_eq!(
        person.client.revoke_secret(space, cut, None).await.unwrap(),
        first_end,
        "a lost publication answer must not append another end"
    );
    let explanation = person
        .daemon
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Secret(revoked),
            diagram: false,
        })
        .await
        .reply;
    assert!(
        matches!(explanation, Reply::Completed { .. }),
        "{explanation:?}"
    );
    assert!(
        serde_json::to_string(&explanation)
            .unwrap()
            .contains("rotate the credential at its source")
    );
    let reply = revoke(&person, revoked).await;
    assert!(
        serde_json::to_string(&reply)
            .unwrap()
            .contains("rotate the credential at its source")
    );
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    eventually("the revocation", || ended(&c_custodian, revoked)).await;
    assert!(!ended(&c_custodian, left).await, "another secret stands");

    // A relay moves three of eight uses and never mints a second generation.
    confer(&person, &d, space, &["secret:use", "secret:share"]).await;
    let refused_plan = put(
        &person,
        credential(space, VALUE_LEN, &[(who(&b), 8)], &[who(&d)]),
    )
    .await
    .unwrap();
    let refused = give(&person, &phone, refused_plan, &fresh()).await;
    eventually("the relayer holds the gift before refusal", || async {
        b.remaining(refused).await == Some(8)
    })
    .await;
    let fault = "secret.relay.before_accept";
    rtk_env::failpoints::set(fault, rtk_env::failpoints::Action::Error);
    let first = b.relay(refused, who(&d), 3, 11).await;
    assert!(matches!(first, Ok(3) | Err(Outcome::PolicyDenied)));
    eventually("the relayer learns of the recipient refusal", || async {
        b.relay(refused, who(&d), 3, 11).await == Err(Outcome::PolicyDenied)
    })
    .await;
    rtk_env::failpoints::remove(fault);
    assert_eq!(b.remaining(refused).await, Some(5));
    assert_eq!(d.remaining(refused).await, None);
    assert!(matches!(
        revoke(&person, refused).await,
        Reply::Completed { .. }
    ));

    let plan = put(
        &person,
        credential(space, VALUE_LEN, &[(who(&b), 8)], &[who(&d)]),
    )
    .await
    .unwrap();
    let passed = give(&person, &phone, plan, &fresh()).await;
    eventually("the original eight uses", || async {
        b.remaining(passed).await == Some(8)
    })
    .await;
    let fault = "secret.message.before_release";
    rtk_env::failpoints::set(fault, rtk_env::failpoints::Action::Error);
    let failed = b.relay(passed, who(&d), 3, 12).await;
    rtk_env::failpoints::remove(fault);
    assert_eq!(failed, Err(Outcome::PolicyDenied));
    assert_eq!(d.remaining(passed).await, None);
    assert_eq!(b.remaining(passed).await, Some(5));
    assert_eq!(b.relay(passed, who(&d), 3, 12).await, Ok(3));
    // §21.1: whoever passed it on sees to whom, in the ledger that says so.
    let explain = ExplainRequest {
        target: ExplainTarget::Secret(passed),
        diagram: false,
    };
    let Reply::Completed { result } = b.daemon.call::<ops::Explain>(&explain).await.reply else {
        panic!("the relayed gift is explained")
    };
    assert_eq!(result.secret.unwrap().relays, [who(&d)]);
    eventually("the transferred partition", || async {
        b.remaining(passed).await == Some(5) && d.remaining(passed).await == Some(3)
    })
    .await;
    // More uses for somebody who has some: either they arrive or they stay, but none is lost.
    assert_eq!(
        b.relay(passed, who(&d), 2, 14).await,
        Err(Outcome::PolicyDenied)
    );
    eventually("all eight uses are still with one of the two", || async {
        let (left, passed_on) = (b.remaining(passed).await, d.remaining(passed).await);
        left.zip(passed_on).is_some_and(|(left, on)| left + on == 8)
    })
    .await;
    assert_eq!(
        d.relay(passed, who(&c), 1, 13).await,
        Err(Outcome::PolicyDenied)
    );
    assert!(matches!(
        revoke(&person, passed).await,
        Reply::Completed { .. }
    ));
    eventually("the same end at both custodians", || async {
        ended(&b_custodian, passed).await && ended(&d_custodian, passed).await
    })
    .await;

    // ---- More uses for the same recipient: beyond as many as it first got, on two signatures ----
    let metadata = |add: u64| {
        let mut metadata = credential(space, VALUE_LEN, &[(who(&b), 4)], &[]);
        if add != 0 {
            metadata["policy"]["budget"] = serde_json::json!({
                "mode": "carry", "add": [{"recipient": who(&b), "size": add}],
            });
        }
        metadata
    };
    let plan = put(&person, metadata(0)).await.unwrap();
    let topped = give(&person, &phone, plan, &fresh()).await;
    eventually("the first four uses", || async {
        b.remaining(topped).await == Some(4)
    })
    .await;
    let plan = replace(&person, metadata(4), Some(topped)).await.unwrap();
    give(&person, &phone, plan, &fresh()).await;
    eventually("four more on one signature", || async {
        b.remaining(topped).await == Some(8)
    })
    .await;
    let plan = replace(&person, metadata(1), Some(topped)).await.unwrap();
    staged(&plan, &fresh()).await;
    let (_, alone) = confirm(&person, &phone, plan.proposal.unwrap()).await;
    assert_eq!(alone.outcome(), Some(&Outcome::PolicyDenied), "{alone:?}");
    assert_eq!(b.remaining(topped).await, Some(8));
    let both = sdk::controller_keys(who(&person));
    let (_, seconded) = confirm_with(&person, &phone, plan.proposal.unwrap(), &both).await;
    assert!(matches!(seconded, Reply::Completed { .. }), "{seconded:?}");
    eventually("the ninth use on two signatures", || async {
        b.remaining(topped).await == Some(9)
    })
    .await;
    assert!(matches!(
        revoke(&person, topped).await,
        Reply::Completed { .. }
    ));

    // ---- The policy names who approves a relay (§6.9): the person does, on their other device ----
    confer(&person, &person, space, &["approval:sign"]).await;
    let mut metadata = credential(space, VALUE_LEN, &[(who(&b), 8)], &[who(&d)]);
    metadata["policy"]["relay_approvers"] = serde_json::json!([who(&person)]);
    let plan = put(&person, metadata).await.unwrap();
    let guarded = give(&person, &phone, plan, &fresh()).await;
    eventually("the gift that waits for approvals", || async {
        b.remaining(guarded).await == Some(8)
    })
    .await;
    let asks = async || {
        let page = PageRequest {
            space: Some(space),
            cursor: None,
            limit: 16,
        };
        match person.daemon.call::<ops::ApprovalList>(&page).await.reply {
            Reply::Completed { result } => result.items,
            reply => panic!("{reply:?}"),
        }
    };
    for _ in 0..2 {
        assert_eq!(
            b.relay(guarded, who(&d), 3, 15).await,
            Err(Outcome::PolicyDenied)
        );
    }
    eventually("the person to be asked", || async {
        asks().await.len() == 1
    })
    .await;
    let asked = asks().await.remove(0);
    assert_eq!(asked.requester, who(&b));
    for shown in [
        guarded.to_string(),
        who(&d).to_string(),
        "3 of the uses".into(),
    ] {
        assert!(asked.rendered.contains(&shown), "{}", asked.rendered);
    }
    approve(&person, &phone, asked.message).await;
    // The approval is of that relay. Two uses under another request are asked for again.
    assert_eq!(
        b.relay(guarded, who(&d), 2, 16).await,
        Err(Outcome::PolicyDenied)
    );
    assert_eq!(b.remaining(guarded).await, Some(8));
    eventually("the approval to reach the relayer", || async {
        b.relay(guarded, who(&d), 3, 15).await == Ok(3)
    })
    .await;
    eventually("the approved uses", || async {
        b.remaining(guarded).await == Some(5) && d.remaining(guarded).await == Some(3)
    })
    .await;
    assert!(matches!(
        revoke(&person, guarded).await,
        Reply::Completed { .. }
    ));

    // ---- Revoked with the broker out of reach, while a rotation waits for its activation ----
    let away = given(&person, &[(who(&c), 4)], None).await;
    eventually("one more secret", || async {
        c.remaining(away).await == Some(4)
    })
    .await;
    let plan = replace(
        &person,
        credential(space, VALUE_LEN, &[(who(&c), 4)], &[]),
        Some(away),
    )
    .await
    .unwrap();
    staged(&plan, &fresh()).await;
    let waiting = put(&person, credential(space, VALUE_LEN, &[(who(&c), 2)], &[]))
        .await
        .unwrap();
    staged(&waiting, &fresh()).await;
    sdk::stopped(&person.client).await;
    let reply = revoke(&person, away).await;
    assert!(
        matches!(
            &reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                reason: Some(reason),
                ..
            } if reason.contains("not published yet")
        ),
        "{reply:?}"
    );
    assert!(!ended(&c_custodian, away).await);
    let (member, state) = person.stop().await;
    // Exercise the real inventory threshold without 4097 network ceremonies. Each
    // extra directory entry links to the same retained record of a revoked secret.
    let records = state.path().join("secret-policies");
    let retained = records.join(format!("{}.rce", revoked.to_bare_string()));
    let padding: Vec<_> = (1..=4097u128)
        .map(|index| {
            let id = rtk_types::SecretHandleId::from_bytes(index.to_le_bytes());
            let path = records.join(format!("{}.rce", id.to_bare_string()));
            std::fs::hard_link(&retained, &path).unwrap();
            path
        })
        .collect();
    let person = Party::resume(&world, member, state, Some(person_peer)).await;
    eventually("the revocation once the broker is back", || {
        ended(&c_custodian, away)
    })
    .await;
    let (ready, confirmed) = confirm(&person, &phone, waiting.proposal.unwrap()).await;
    assert!(matches!(confirmed, Reply::Completed { .. }));
    eventually("the waiting proposal reached its recipient", || async {
        c.remaining(ready).await == Some(2)
    })
    .await;
    for path in padding {
        std::fs::remove_file(path).unwrap();
    }
    assert!(matches!(
        revoke(&person, ready).await,
        Reply::Completed { .. }
    ));
    assert!(
        find_refused(&person, &phone, plan.proposal.unwrap()).await,
        "the rotation that waited does not bring it back"
    );

    let later = given(&person, &[(who(&c), 3)], None).await;
    eventually("a secret given after the backup", || async {
        c.remaining(later).await == Some(3)
    })
    .await;

    // ---- A custodian brought back from before all that is told again (§7.11 "Backups") ----
    let (c_custodian, c_peer) = separate_custodian(before.path(), true).await;
    c_peer.assume_published();
    assert!(!ended(&c_custodian, revoked).await, "it knows of no end");
    let (member, state) = c.stop().await;
    let mut c = Party::resume(&world, member, state, Some(apart(c_peer))).await;
    eventually("the ends at the restored custodian", || async {
        ended(&c_custodian, revoked).await && c_custodian.explain(handle).await.unwrap().burned
    })
    .await;
    assert!(!ended(&c_custodian, left).await, "another secret stands");

    // What it was given since the backup may be spent already: it does not get it again.
    eventually("the word on what it lost", || async {
        let reply = c
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle: later })
            .await
            .reply;
        matches!(
            reply,
            Reply::Reported { reason: Some(reason), .. } if reason.contains("was restored")
        )
    })
    .await;
    assert!(c_custodian.explain(later).await.is_err());

    // ---- The recipient's own rule decides, and nothing moves without it (§12.9) ----
    // It said yes to this one, and changes its mind before its custodian takes it in.
    c.reception.abort();
    let _ = (&mut c.reception).await;
    let declined = given(&person, &[(who(&c), 1)], None).await;
    eventually("the gift that waits for the recipient", || async {
        let waiting = c.endpoint().received_secrets().await.unwrap();
        waiting.iter().any(|given| given.gift.handle == declined)
    })
    .await;
    sdk::refuse_secrets(&world.pki, &c.member).await;
    c.reception = tokio::spawn(c.daemon.context.clone().run_secret_reception());
    eventually("the recipient's refusal", || async {
        let notice = c.endpoint().secret_delivery_notice(declined).await;
        notice.unwrap() == Some(Outcome::DeclinedByRecipientPolicy)
    })
    .await;
    let request = SecretRequest { handle: declined };
    let shown = c.daemon.call::<ops::SecretGet>(&request).await.reply;
    assert!(
        matches!(
            &shown,
            Reply::Reported {
                outcome: Outcome::DeclinedByRecipientPolicy,
                reason: Some(reason),
                ..
            } if reason.contains("consent policy")
        ),
        "{shown:?}"
    );
    let taken_back = revoke(&person, declined).await;
    assert!(
        matches!(taken_back, Reply::Completed { .. }),
        "{taken_back:?}"
    );
    // A supported custody class cannot predict the recipient's private answer.
    let proposal = credential(space, VALUE_LEN, &[(who(&c), 1)], &[]);
    let preview = person
        .daemon
        .call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Secret(SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata: serde_json::from_value(proposal.clone()).unwrap(),
                generate: None,
                exchange: None,
                rotates: None,
            }),
            cached_only: true,
        })
        .await
        .reply;
    let Reply::Completed { result } = preview else {
        panic!("{preview:?}")
    };
    assert_eq!(result.secrets.len(), 1);
    assert_eq!(result.secrets[0].principal, who(&c));
    assert_eq!(result.secrets[0].outcome, Some(Outcome::Unknown));
    assert!(
        result
            .unknown
            .iter()
            .any(|reason| reason.contains("consent"))
    );
    assert_eq!(
        put(&person, proposal).await.err(),
        Some(Outcome::DeclinedByRecipientPolicy)
    );

    // ---- Somebody takes the person out while they are leaving: they have left (§7.11, §12.4) ----
    let other = team(&world, &person, &[&b]).await;
    confer(&person, &person, other, &["secret:create", "secret:share"]).await;
    confer(&person, &b, other, &["secret:use", "space:admin"]).await;
    let metadata = credential(other, VALUE_LEN, &[(who(&b), 2)], &[]);
    let plan = put(&person, metadata).await.unwrap();
    let taken = give(&person, &phone, plan, &fresh()).await;
    eventually("the secret in the other space", || async {
        b.remaining(taken).await == Some(2)
    })
    .await;
    // The daemon looked at the space and noted the end of the secret, and stops there for a while.
    const NOTED: &str = "secret.end.written";
    let ends = || {
        let ends = std::fs::read_dir(person.state.path().join("secret-ends"));
        ends.unwrap().count()
    };
    let before = ends();
    let pause = rtk_env::failpoints::set_sleep(NOTED, 150_000);
    let asked = SpaceLeaveRequest {
        space: other,
        leave_unadministered: true,
    };
    let (left_there, ()) = tokio::join!(person.daemon.call::<ops::SpaceLeave>(&asked), async {
        eventually("the end that is noted", || async {
            pause.is_held() && ends() > before
        })
        .await;
        let removal = RemoveRequest {
            space: other,
            principal: who(&person),
            since: None,
            device: None,
        };
        let removed = b.daemon.call::<ops::SpaceRemove>(&removal).await.reply;
        assert!(matches!(removed, Reply::Completed { .. }), "{removed:?}");
        eventually("the removal at the person's device", || async {
            let info = person.endpoint().space_info(other).await.unwrap();
            info.state == rtk_sdk::SpaceState::Removed
        })
        .await;
        assert!(pause.is_held(), "the device was removed during the leave");
        rtk_env::failpoints::remove(NOTED);
    });
    assert!(
        matches!(
            &left_there.reply,
            Reply::Completed { result } if result.ended_secrets == 1
        ),
        "{:?}",
        left_there.reply
    );
    // B hears of the noted end or of the removal first: the one closes the secret, the other
    // deletes it.
    eventually("the end of the secret in the other space", || async {
        let held = b_custodian.explain(taken).await.unwrap();
        held.revoked || held.burned
    })
    .await;

    // ---- Whoever leaves ends what they gave first, while the space's journal still takes it ----
    let leaving = person
        .daemon
        .call::<ops::SpaceLeave>(&SpaceLeaveRequest {
            space,
            leave_unadministered: true,
        })
        .await
        .reply;
    assert!(
        matches!(
            &leaving,
            Reply::Reported {
                outcome: Outcome::LeavePending,
                reason: Some(reason),
                ..
            } if reason.contains("3 secrets you shared")
        ),
        "{leaving:?}"
    );
    eventually("the end of what the person gave", || {
        ended(&c_custodian, left)
    })
    .await;

    // ---- The value is in nothing an endpoint, the person's daemon or the broker stored ----
    // What a running device holds open, its socket among it, is no stored file to read.
    let mut stored = Vec::new();
    for party in [person, b, c, d] {
        stored.push(party.stop().await);
    }
    supervisor.shutdown().await.unwrap();
    let scanner = CanaryScanner::new(planted.into_inner().unwrap()).unwrap();
    for answer in &seen_by_agent {
        assert!(scanner.scan(answer.as_bytes()).is_empty(), "{answer}");
    }
    for root in stored
        .iter()
        .flat_map(|(member, state)| [member.dir.path(), state.path()])
        .chain([world.dir.path()])
        .chain(homes.iter().map(|home| home.path()))
    {
        let leaks = scanner.scan_dir(root).unwrap();
        assert!(leaks.is_empty(), "the value is in {root:?}: {leaks:?}");
    }
}

/// §7.11 R-IND′: a person exchanged a code for a credential and gave an agent on another computer a
/// share of it. It is replaced, and then its issuer revokes the old value. The agent's own daemon
/// reads that in the space and hands it to its custodian, whose card says so from then on.
#[test]
fn a_recipients_custodian_learns_that_the_issuer_revoked_what_it_held() {
    on_a_large_stack(revoked_at_its_issuer);
}

async fn revoked_at_its_issuer() {
    use rtk_testkit::credential_api::{AUTHORIZATION_CODE, CredentialApi, OAUTH_CLIENT};
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let held = || KeyCustody::PrincipalHeld;
    let mut human = world.member(9411, PrincipalKind::Human, held()).await;
    let phone = human.link_device(&world.pki, 9412).await;
    let homes = [(); 2].map(|()| rtk_testkit::private_tempdir().unwrap());
    let ca = rtk_testkit::TestCa::new();
    let issued = Canary::generate(&mut OsRng);
    let issuer = CredentialApi::start(&ca, issued.value()).await;
    let network = rtkd_core::custody::NetworkProvision {
        ca: ca.cert_der().to_vec(),
        destinations: vec![rtkd_core::custody::PinnedDestination {
            origin: issuer.origin(),
            addresses: vec!["127.0.0.1".parse().unwrap()],
            spki: issuer.spki(),
        }],
        postgres: None,
        bounds: Default::default(),
        ports: Vec::new(),
    };
    let network = rtk_codec::to_vec(&network).unwrap();
    let reaches = |home: &std::path::Path| {
        std::fs::write(home.join("custodian-network.rce"), &network).unwrap();
    };
    reaches(homes[0].path());
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        homes[0].path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let (custodian, peer) = separate_custodian(homes[1].path(), true).await;
    let peer = CustodianPeer::Remote(Arc::new(peer.assume_vouched()));
    let mut person = Party::start(&world, human, Some(CustodianPeer::Local(role))).await;
    reaches(person.state.path());
    let agent = world.member(9413, PrincipalKind::Agent, held()).await;
    let mut agent = Party::start(&world, agent, Some(peer)).await;
    sdk::introduce(&person.member, &agent.member).await;
    for party in [&person, &agent] {
        eventually("this device's custodian to be certified", || async {
            let entry = party.endpoint().kt_entry(None, 1).await.unwrap();
            entry.is_some_and(|entry| !entry.custodian_keys.is_empty())
        })
        .await;
    }
    let space = team(&world, &person, &[&agent]).await;
    publish(&world, &mut [&mut person, &mut agent]).await;
    let declared = [
        phone.endpoint.posture(phone.device).await.unwrap().unwrap(),
        world
            .pki
            .posture(agent.endpoint(), 2, EnforcementClass::X1)
            .await,
    ];
    for reader in [&person, &agent] {
        for posture in &declared {
            let endpoint = reader.endpoint();
            endpoint.record_posture(posture.clone()).await.unwrap();
        }
    }
    confer(&person, &person, space, &["secret:create", "secret:share"]).await;
    custodian
        .pin_feed(agent.endpoint().sequencer_key(space).await.unwrap())
        .unwrap();
    confer(&person, &agent, space, &["secret:use"]).await;
    let to = [(agent.member.principal, 5)];

    let mut metadata = credential(space, AUTHORIZATION_CODE.len(), &to, &[]);
    metadata["origin"] = "exchange".into();
    let reply = person
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: None,
            exchange: Some(SecretExchangeInput {
                token_url: format!("{}/oauth/token", issuer.origin()),
                client_id: OAUTH_CLIENT.into(),
                redirect_uri: "https://localhost/callback".into(),
                settlement_url: Some(format!("{}/oauth/settle", issuer.origin())),
            }),
            rotates: None,
        })
        .await
        .reply;
    let Reply::Completed {
        result: SecretPutResult::Handoff(plan),
    } = reply
    else {
        panic!("{reply:?}")
    };
    let handle = give(&person, &phone, plan, AUTHORIZATION_CODE.as_bytes()).await;
    let holds = async |generation| {
        eventually("the agent's custody", || async {
            custodian
                .explain(handle)
                .await
                .is_ok_and(|held| held.policy.generation == rtk_types::Generation(generation))
        })
        .await;
    };
    holds(1).await;
    let next = credential(space, VALUE_LEN, &to, &[]);
    let plan = replace(&person, next, Some(handle)).await.unwrap();
    let value = Canary::generate(&mut OsRng);
    give(&person, &phone, plan, value.value()).await;
    holds(2).await;

    // What the agent reads of the handle, from its own daemon.
    let confirmed = async || {
        let request = SecretRequest { handle };
        match agent.daemon.call::<ops::SecretGet>(&request).await.reply {
            Reply::Completed { result } => {
                let shown = result.handle.decode().unwrap();
                shown
                    .labels()
                    .iter()
                    .any(|label| label == rtk_secrets::labels::ISSUER_CONFIRMED)
            }
            _ => false,
        }
    };
    let retire = async |client: Option<&str>| {
        let request = ReplacementRequest {
            handle,
            generation: rtk_types::Generation(1),
            client_id: client.map(str::to_owned),
            propagation_seconds: None,
        };
        let reply = person
            .daemon
            .call::<ops::SecretRetire>(&request)
            .await
            .reply;
        assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    };
    // The person's own claim asks nobody and tells nobody.
    retire(None).await;
    assert_eq!(issuer.revoked(), 0);
    assert!(!confirmed().await);
    retire(Some(OAUTH_CLIENT)).await;
    assert_eq!(issuer.revoked(), 1);
    eventually("the issuer's word in the agent's custody", confirmed).await;

    for party in [person, agent] {
        party.stop().await;
    }
    supervisor.shutdown().await.unwrap();
}

/// SEC-7.11-REGISTER, §4.9: two agents of one installation share its custodian, which holds a secret
/// for one of them. A person gives each the same value in a secret of its own, and what ends for one
/// goes on for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_that_share_a_custodian_each_get_the_same_value_for_themselves() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let clock = sdk::OffClock::default();
    let world = deployment::Deployment::start_on(Arc::new(clock.clone())).await;
    let held = || KeyCustody::PrincipalHeld;
    let mut human = world.member(9301, PrincipalKind::Human, held()).await;
    let phone = human.link_device(&world.pki, 9302).await;
    let homes = [(); 2].map(|()| rtk_testkit::private_tempdir().unwrap());
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        homes[0].path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let (custodian, shared, mut serving) = served_custodian(homes[1].path(), true).await;
    let shared = CustodianPeer::Remote(Arc::new(shared.assume_vouched()));
    let creator = CustodianPeer::Local(role);
    let mut person = Party::start(&world, human, Some(creator.clone())).await;
    // Start with a stale class report, whichever T-CELL this host has.
    let mut recovered = (*person.daemon.context).clone();
    let unavailable = creator
        .describe()
        .await
        .unwrap()
        .veiled_unavailable()
        .is_some();
    let veiled: rtk_types::CapabilityId = "secret.veiled".parse().unwrap();
    recovered.classes.unavailable.retain(|id| id != &veiled);
    if !unavailable {
        recovered.classes.unavailable.push(veiled.clone());
    }
    let runtime = recovered.endpoint.as_ref().unwrap();
    assert_eq!(
        recovered.lifecycle.prepare_custody(&creator, runtime).await,
        unavailable
    );
    assert_eq!(
        recovered
            .current_classes()
            .await
            .unavailable
            .contains(&veiled),
        unavailable
    );
    let agent = world.member(9303, PrincipalKind::Agent, held()).await;
    let mut b = Party::start(&world, agent, Some(shared.clone())).await;
    let agent = world.member(9304, PrincipalKind::Agent, held()).await;
    let mut c = Party::start(&world, agent, Some(shared.clone())).await;
    for (left, right) in [(&person, &b), (&person, &c), (&b, &c)] {
        sdk::introduce(&left.member, &right.member).await;
    }
    for party in [&person, &b, &c] {
        eventually("this agent's custodian to be certified", || async {
            let entry = party.endpoint().kt_entry(None, 1).await.unwrap();
            entry.is_some_and(|entry| !entry.custodian_keys.is_empty())
        })
        .await;
    }
    let space = team(&world, &person, &[&b, &c]).await;
    publish(&world, &mut [&mut person, &mut b, &mut c]).await;
    let mut declared = vec![phone.endpoint.posture(phone.device).await.unwrap().unwrap()];
    for party in [&b, &c] {
        let class = EnforcementClass::X1;
        declared.push(world.pki.posture(party.endpoint(), 2, class).await);
    }
    for reader in [&person, &b, &c] {
        for posture in &declared {
            let read = reader.endpoint().record_posture(posture.clone());
            read.await.unwrap();
        }
    }
    confer(&person, &person, space, &["secret:create", "secret:share"]).await;
    for party in [&b, &c] {
        confer(&person, party, space, &["secret:use"]).await;
    }
    let (b_is, c_is) = (b.member.principal, c.member.principal);

    // §17.5 "Linux, user install". The person's custodian runs as their own user. It is separate from an
    // agent that the launcher confined, and from nobody else, the daemon's owner included.
    let owner = &person.daemon.context;
    assert_eq!(owner.current_classes().await.custodian, CustodianClass::Sc3);
    let unknown = rtk_api::Request::SecretUse(SecretUseRequest {
        space,
        handle: rtk_types::SecretHandleId::from_bytes([77; 16]),
        request: rtk_types::RequestId::from_bytes([78; 16]),
        use_name: "contained-0".into(),
        args: serde_json::json!({}),
        deadline: person
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(1)),
    });
    for (enforcement, custodian, separate) in [
        (EnforcementClass::X0, CustodianClass::Sc3, false),
        (EnforcementClass::X1, CustodianClass::Sc3, false),
        (EnforcementClass::X2, CustodianClass::Sc2, true),
    ] {
        let class = rtk_adapters::activation::RunClass {
            enforcement,
            custodian,
        };
        let refused = owner.dispatch_as_run_at(class, unknown.clone()).await;
        let outcome = refused.expect_err("nobody has this secret").outcome();
        assert_eq!(
            outcome != Outcome::UnsupportedForRecipient,
            separate,
            "{class:?}: {outcome:?}"
        );
    }

    let both = credential(space, VALUE_LEN, &[(b_is, 5), (c_is, 5)], &[]);
    assert_eq!(
        put(&person, both).await.err(),
        Some(Outcome::PolicyDenied),
        "one secret would end for both when it ends for one"
    );
    let canary = Canary::generate(&mut OsRng);
    let give_to = async |who| {
        let mut metadata = credential(space, VALUE_LEN, &[(who, 5)], &[]);
        if who == b_is {
            let forms = [
                ContainedForm::Env {
                    name: "CREDENTIAL".into(),
                },
                ContainedForm::File {
                    path: "/run/credential".into(),
                },
                ContainedForm::Stdin {},
            ];
            metadata["policy"]["contained_uses"] = serde_json::json!(forms.map(|form| serde_json::json!({
                "form":form, "destination":{"kind":"executable","digest":"12".repeat(32),"arguments":[]},
                "rate":{"uses":10,"per":60000}
            })));
        }
        let plan = put(&person, metadata).await;
        give(&person, &phone, plan.unwrap(), canary.value()).await
    };
    let (for_b, for_c) = (give_to(b_is).await, give_to(c_is).await);
    eventually("the same value in both agents' custody", || async {
        b.remaining(for_b).await == Some(5) && c.remaining(for_c).await == Some(5)
    })
    .await;
    assert_eq!(b.remaining(for_c).await, None);
    assert_eq!(c.remaining(for_b).await, None);

    // §12.6. The mediated caller has a live grant and separate custody, but no X2 process.
    let classes = b.daemon.context.current_classes().await;
    assert_eq!(classes.enforcement, EnforcementClass::X1);
    assert_eq!(classes.custodian, CustodianClass::Sc1);
    for index in 0..3 {
        let request = SecretUseRequest {
            space,
            handle: for_b,
            request: rtk_types::RequestId::from_bytes([80 + index; 16]),
            use_name: format!("contained-{index}"),
            args: serde_json::json!({}),
            deadline: b.endpoint().now().saturating_add(DurationMs::from_mins(1)),
        };
        let reply = b.daemon.call::<ops::SecretUse>(&request).await.reply;
        assert!(
            matches!(
                reply,
                Reply::Reported {
                    outcome: Outcome::CapabilityAbsent,
                    ..
                }
            ),
            "{index}: {reply:?}"
        );
    }
    assert_eq!(b.remaining(for_b).await, Some(5));

    let reply = revoke(&person, for_b).await;
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    // The handle still shows; its custodian uses the value no more.
    eventually("the end of one agent's secret", || async {
        custodian.explain(for_b).await.unwrap().revoked
    })
    .await;
    let other = custodian.explain(for_c).await.unwrap();
    assert!(!other.revoked && !other.burned, "the other agent's stands");
    assert_eq!(c.remaining(for_c).await, Some(5));

    // §8.4. The broker, creator and recipient clocks cross the policy deadline
    // while both daemons are off. Neither value has been used.
    let expires = person
        .endpoint()
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(3));
    let short = async || {
        let mut metadata = credential(space, VALUE_LEN, &[(b_is, 2)], &[]);
        metadata["policy"]["expiry"] = serde_json::json!(expires);
        let plan = put(&person, metadata).await.unwrap();
        give(&person, &phone, plan, Canary::generate(&mut OsRng).value()).await
    };
    let expired = short().await;
    let rotated = short().await;
    eventually("both first generations held", || async {
        b.remaining(expired).await == Some(2) && b.remaining(rotated).await == Some(2)
    })
    .await;
    let message = message_of(&person, space, expired).await;
    let payload = person.endpoint().sealed_secret(message).await.unwrap();
    let envelope = rtk_codec::to_vec(&payload.envelopes[0]).unwrap();
    let retained = |party: &Party, directory: &str| {
        std::fs::read(
            party
                .state
                .path()
                .join(directory)
                .join(format!("{}.rce", expired.to_bare_string())),
        )
        .unwrap()
        .windows(envelope.len())
        .any(|part| part == envelope.as_slice())
    };
    assert!(retained(&person, "secret-policies") && retained(&b, "secret-received"));
    let plan = replace(
        &person,
        credential(space, VALUE_LEN, &[(b_is, 4)], &[]),
        Some(rotated),
    )
    .await
    .unwrap();
    give(&person, &phone, plan, Canary::generate(&mut OsRng).value()).await;
    eventually("live replacement", || async {
        b.remaining(rotated).await == Some(4)
    })
    .await;
    c.stop().await;
    let (recipient, received) = b.stop().await;
    let (maker, made) = person.stop().await;
    assert!(maker.endpoint.now() < expires);
    clock.set(181_000);
    let person = Party::resume(&world, maker, made, Some(creator)).await;
    let b = Party::resume(&world, recipient, received, Some(shared)).await;
    eventually(
        "the policy expiry deletes every copy of its generation",
        || async {
            !retained(&person, "secret-policies")
                && !retained(&b, "secret-received")
                && custodian.explain(expired).await.unwrap().burned
                && person.endpoint().sealed_secret(message).await.is_err()
                && b.endpoint().sealed_secret(message).await.is_err()
        },
    )
    .await;
    let gift = person
        .endpoint()
        .secret_given(expired)
        .await
        .unwrap()
        .unwrap()
        .gift;
    assert_eq!(
        person.endpoint().secret_standing(gift).await.unwrap(),
        rtk_sdk::SecretStanding::Ended(rtk_sdk::SecretEnd::Expired)
    );
    person.stop().await;
    b.stop().await;
    supervisor.shutdown().await.unwrap();
    let custodian = serving.update(custodian).await;
    assert!(custodian.explain(expired).await.unwrap().burned);
    let live = custodian.explain(rotated).await.unwrap();
    assert_eq!(live.policy.generation, rtk_types::Generation(2));
    assert!(!live.burned && !live.revoked);
    let creator = rusqlite::Connection::open_with_flags(
        homes[0].path().join("custodian/custodian.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let leftovers: i64 = creator
        .query_row(
            "SELECT count(*) FROM custodian_records WHERE key LIKE 'pending/%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(leftovers, 0);
}

/// A bridge is a service principal (§17.5). The credential its operator creates for it is sealed to
/// its own device and is no gift, so the confirmation completes; nobody gives it one (§7.11).
/// What refuses an activation is said by the confirmation that asked for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_holds_a_credential_of_its_own_and_is_given_none() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let homes = [(); 2].map(|()| rtk_testkit::private_tempdir().unwrap());
    let supervisors = homes.each_ref().map(|home| {
        Supervisor::start_in(
            SupervisorPlan::user(&rtkd),
            RestartPolicy {
                max_restarts: 0,
                start_timeout: Duration::from_secs(180),
                ..Default::default()
            },
            Arc::new(rtk_env::SystemClock),
            home.path().to_owned(),
        )
        .unwrap()
    });
    let mut custodians = Vec::new();
    for supervisor in &supervisors {
        let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
        role.wait_running().await.unwrap();
        custodians.push(CustodianPeer::Local(role));
    }
    let operated = KeyCustody::OperatedBy("bridge-operator".parse().unwrap());
    let mut bridge = world.member(9401, PrincipalKind::Service, operated).await;
    let phone = bridge.link_device(&world.pki, 9402).await;
    let human = world.member(9403, PrincipalKind::Human, KeyCustody::PrincipalHeld);
    let human = human.await;
    let mut person = Party::start(&world, human, custodians.pop()).await;
    let mut service = Party::start(&world, bridge, custodians.pop()).await;
    sdk::introduce(&service.member, &person.member).await;
    for party in [&service, &person] {
        eventually("this device's custodian to be certified", || async {
            let entry = party.endpoint().kt_entry(None, 1).await.unwrap();
            entry.is_some_and(|entry| !entry.custodian_keys.is_empty())
        })
        .await;
    }
    let space = team(&world, &service, &[&person]).await;
    publish(&world, &mut [&mut service, &mut person]).await;
    let declared = phone.endpoint.posture(phone.device).await.unwrap();
    let read = service.endpoint().record_posture(declared.unwrap());
    read.await.unwrap();
    let rights = ["secret:create", "secret:share", "secret:use"];
    for party in [&service, &person] {
        confer(&service, party, space, &rights).await;
    }
    let me = service.member.principal;

    let own = || credential(space, VALUE_LEN, &[(me, 5)], &[]);
    let canary = Canary::generate(&mut OsRng);
    let plan = put(&service, own()).await.unwrap();
    let handle = give(&service, &phone, plan, canary.value()).await;
    // Its custodian runs as the same user here and takes it in with its first use.
    let request = SecretRequest { handle };
    let shown = service.daemon.call::<ops::SecretGet>(&request).await.reply;
    assert!(matches!(shown, Reply::Completed { .. }), "{shown:?}");

    // One taken back before the person confirmed it.
    let plan = put(&service, own()).await.unwrap();
    staged(&plan, Canary::generate(&mut OsRng).value()).await;
    let asked = plan.proposal.unwrap();
    let shown = service
        .daemon
        .call::<ops::ProposalGet>(&ProposalRequest { proposal: asked })
        .await
        .reply;
    let Reply::Completed { result } = shown else {
        panic!("the activation proposal: {shown:?}");
    };
    let policy = result.proposal.decode().unwrap().decision;
    let policy: rtk_secrets::policy::UsePolicy = rtk_codec::from_slice(&policy).unwrap();
    revoke(&service, policy.handle).await;
    let (_, refused) = confirm(&service, &phone, asked).await;
    assert!(
        matches!(
            &refused,
            Reply::Reported {
                outcome: Outcome::SecretUseDenied { .. },
                ..
            }
        ),
        "{refused:?}"
    );

    assert_eq!(
        put(&person, own()).await.err(),
        Some(Outcome::UnsupportedForRecipient),
        "a bridge is given nobody's credential"
    );

    // ---- A deadline before the space's retention floor, at once or by the time it is confirmed ----
    let floor = DurationMs::from_hours(1);
    let base = service.endpoint().space_info(space).await.unwrap();
    let change = rtk_sdk::space_management::PolicyChange {
        retention: rtk_types::RetentionClass::new(floor, None),
        ..Default::default()
    };
    let (change, _) = service
        .endpoint()
        .change_space_policy(space, base.policy_generation, change)
        .await
        .unwrap();
    let accepted = service.client.wait_accepted(change, sdk::WAIT).await;
    accepted.unwrap();
    let until = |lifetime| {
        let mut metadata = own();
        let expiry = service.endpoint().now().saturating_add(lifetime);
        metadata["policy"]["expiry"] = serde_json::json!(expiry);
        (metadata, expiry)
    };
    let (metadata, _) = until(DurationMs::from_mins(30));
    assert_eq!(
        put(&service, metadata).await.err(),
        Some(Outcome::BurnConflictsRetentionFloor)
    );
    let (metadata, expiry) = until(floor.saturating_add(DurationMs::from_secs(20)));
    let plan = put(&service, metadata).await.unwrap();
    staged(&plan, Canary::generate(&mut OsRng).value()).await;
    eventually("less than the floor to be left", || async {
        expiry.saturating_since(service.endpoint().now()) < floor
    })
    .await;
    let (_, late) = confirm(&service, &phone, plan.proposal.unwrap()).await;
    assert!(
        matches!(
            &late,
            Reply::Reported {
                outcome: Outcome::BurnConflictsRetentionFloor,
                ..
            }
        ),
        "{late:?}"
    );

    // ---- A sealed copy that this device kept and that no longer opens stops a change of key ----
    damage(&service, space, handle).await;
    let request = CustodianKeyRequest { replace: None };
    let rotated = service.daemon.call::<ops::CustodianRotate>(&request);
    let rotated = rotated.await.reply;
    assert!(
        matches!(
            &rotated,
            Reply::Reported {
                outcome: Outcome::DecryptFailed,
                ..
            }
        ),
        "{rotated:?}"
    );
    for party in [service, person] {
        party.stop().await;
    }
    for supervisor in supervisors {
        supervisor.shutdown().await.unwrap();
    }
}

/// §7.11 step 3. A member's custodian learns who may use secrets in a space, and what is stopped
/// there, from what the space's owner signed and the broker sequenced. The member's own endpoint
/// only carries it. The owner's program keeps it current by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_custodian_gets_the_spaces_own_word_on_rights_and_stops() {
    use rtk_proto::custody::{AUTHORITY_CONTROL, AndonScope, Shift, UseGrants};
    use rtk_proto::endpoint_feeds::{FeedQuery, FeedSnapshot, verified};
    use rtk_types::Seq;

    let world = deployment::Deployment::start().await;
    let held = || KeyCustody::PrincipalHeld;
    let human = world.member(9601, PrincipalKind::Human, held()).await;
    let agent = world.member(9602, PrincipalKind::Agent, held()).await;
    let a = Party::start(&world, human, None).await;
    let b = Party::start(&world, agent, None).await;
    sdk::introduce(&a.member, &b.member).await;
    let space = team(&world, &a, &[&b]).await;
    let sequencer = b.endpoint().sequencer_key(space).await.unwrap();
    // What a custodian of `party` would be given, checked the way it checks it: from the first control
    // on, or from the grants on.
    let told = async |party: &Party, after: Seq| -> Option<(UseGrants, Vec<Shift>)> {
        let query = FeedQuery {
            control_after: Some(after),
            nonce: rtk_crypto::sha256(&[party.member.device.as_bytes()[0]]),
            device: party.member.device,
            spaces: vec![space],
            cursors: vec![],
        };
        let page = party.client.custodian_feed(query.clone()).await.unwrap();
        let signed: rtk_proto::Signed<FeedSnapshot> =
            rtk_codec::from_slice(&page.snapshot).unwrap();
        let head = verified(&signed, &query, &sequencer)
            .unwrap()
            .custody
            .as_ref()?;
        let anchor = &head.anchor.statement;
        head.anchor
            .verify(&head.members[&anchor.issuer].key)
            .unwrap();
        assert_eq!(anchor.issuer, a.member.device, "only the owner publishes");
        let shown = page.openings?;
        assert_eq!(shown.grants.digest().unwrap(), anchor.grants);
        let mut shifts = Vec::new();
        for mark in &head.controls {
            // One from before this device came in is not readable for it.
            let Some(padded) = shown.controls.get(&mark.seq) else {
                assert!(mark.seq <= anchor.through);
                continue;
            };
            if let Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
                mark.open(padded).unwrap().payload
                && name == AUTHORITY_CONTROL
            {
                shifts.push(Shift::split(&body).unwrap().0.expect("what it changes"));
            }
        }
        Some((shown.grants, shifts))
    };
    let read = async |party: &Party| Some(told(party, Seq(u64::MAX)).await?.0);
    let me = b.member.principal;

    // The owner's own custodian asks first. From then on the owner's program keeps the grants.
    assert!(read(&a).await.is_some());
    eventually("grants without the agent", || async {
        read(&b)
            .await
            .is_some_and(|grants| !grants.users.contains_key(&me))
    })
    .await;
    confer(&a, &b, space, &["secret:use"]).await;
    eventually("grants that name the agent", || async {
        read(&b)
            .await
            .is_some_and(|grants| grants.users.contains_key(&me) && grants.stops.is_empty())
    })
    .await;
    let stop = rtk_proto::AndonControl::StopExecution;
    let scope = AndonScope::Principal(me);
    for raised in [true, false] {
        a.endpoint()
            .andon(space, scope, stop, raised)
            .await
            .unwrap();
        a.client.flush();
        eventually("the stop as the owner signed it", || async {
            read(&b).await.is_some_and(|grants| {
                let stopped = grants.stops.get(&scope);
                stopped.is_some_and(|stop| stop.stop_execution) == raised
            })
        })
        .await;
    }
    // Whoever takes the right away says from whom in the same message, for custodians that have to
    // apply it before anybody signs new grants.
    let owner = a.endpoint();
    let mut rights = owner.authority_view(space, me).await.unwrap().rights;
    rights.retain(|right| right.as_str() != "secret:use");
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(rights),
        ..Default::default()
    };
    owner.publish_authority(space, me, rules).await.unwrap();
    a.client.flush();
    eventually("the agent named as who lost it", || async {
        let Some((_, shifts)) = told(&b, Seq(0)).await else {
            return false;
        };
        let [.., given, taken] = shifts.as_slice() else {
            return false;
        };
        given.gives
            && given.loses.is_empty()
            && !taken.gives
            && taken.loses == [me].into()
            && taken.approvals.is_some()
    })
    .await;
    for party in [a, b] {
        party.stop().await;
    }
}
