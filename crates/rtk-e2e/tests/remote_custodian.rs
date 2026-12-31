//! DMN-17.5-REMOTE-CUSTODIAN, DEC-F2-CUSTODIAN-FLOOR (PRD §17.5 "Any platform, remote custodian",
//! §7.11 SC-1, §25 F2): the shipped `rtkd` and `rtk` keep a person's signing key with a custodian
//! on another machine. The person's laptop uses that custodian, their desk puts the key there, and
//! the laptop signs with it and never holds it, until the desk takes it back. The other machine is a
//! disposable guest with its own kernel and identity.
//!
//! A passing run writes `remote-custodian-proof.json` to the target directory: the exact build it
//! proved. `rtkd release sign-conformance` takes it for that build's conformance record.
//!
//! What this cannot show: a guest is run by this machine, so whoever controls this machine controls
//! it. The product cannot tell such a guest from a separate machine either.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/guest.rs"]
#[allow(dead_code)]
mod guest;
#[path = "support/own_devices.rs"]
#[allow(dead_code)]
mod own_devices;
#[path = "../examples/release-records.rs"]
#[allow(dead_code)]
mod release_records;
#[path = "support/remote_custodian.rs"]
mod remote;
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use own_devices::{eventually, joins, provision, puts_on_the_laptop, rtk};
use rtk_api::{dto::*, ops};
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::{CustodianClass, SecretHandleId};
use serde_json::{Value, json};
use support::{Daemon, completed};

/// How the other machine's clock stands to this one's, in milliseconds, while everything is set up.
const BEHIND: i64 = -400;

/// The classes `device` reports, once its custodian's is `class`.
async fn reports(device: &Daemon, class: CustodianClass) -> ClassReport {
    eventually("the custodian class", async || {
        let classes = completed(device.call::<ops::DaemonStatus>(&Empty {}).await).classes;
        if classes.custodian == class {
            Ok(classes)
        } else {
            Err(json!(classes))
        }
    })
    .await
}
/// The metadata the guide tells a person to write for a key that signs JWTs.
fn documented_key() -> Value {
    let guide = include_str!("../../rtkd-core/README.md");
    let (_, example) = guide.split_once("write this to `key.json`").unwrap();
    let (_, example) = example.split_once("```json").unwrap();
    let (example, _) = example.split_once("```").unwrap();
    serde_json::from_str(example).unwrap()
}
/// The laptop's own `rtk secret use` of the signing key `handle`.
async fn signs(
    laptop: &Daemon,
    space: rtk_types::SpaceId,
    handle: SecretHandleId,
    via_api: bool,
) -> Value {
    let mut request = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut request);
    let deadline = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_mins(5));
    let ask = json!({
        "space": space,
        "request": rtk_types::RequestId::from_bytes(request),
        "handle": handle,
        "use_name": "bound:jwt:sign_jwt",
        "args": {"parameters": {
            "iss": "https://issuer.example", "aud": "api.example", "kid": "k1", "sub": "laptop",
            "scope": "read", "lifetime_s": 60,
        }},
        "deadline": deadline,
    });
    if via_api {
        let reply = laptop
            .call::<ops::SecretUse>(&serde_json::from_value(ask).unwrap())
            .await;
        serde_json::to_value(reply.reply).unwrap()
    } else {
        rtk(laptop, &["secret", "use", "--args", &ask.to_string()]).await
    }
}

/// AT-EXT-12 (PRD §7.11, §16.1): a module on the laptop asks for `handle`'s own use. Without a grant
/// of it nothing is signed. With one, the module gets what the use returned: the token.
async fn signed_by_an_extension(
    laptop: &mut Daemon,
    space: rtk_types::SpaceId,
    handle: SecretHandleId,
) -> String {
    let args = json!({"parameters": {
        "iss": "https://issuer.example", "aud": "api.example", "kid": "k1",
        "sub": "extension", "scope": "read", "lifetime_s": 60,
    }});
    let (_, output) = extension_use(laptop, space, handle, "bound:jwt:sign_jwt", args).await;
    output["token"].as_str().unwrap().to_owned()
}

async fn extension_use(
    laptop: &mut Daemon,
    space: rtk_types::SpaceId,
    handle: SecretHandleId,
    use_name: &str,
    arguments: Value,
) -> (rtk_types::RequestId, Value) {
    use rtk_wasm::{Capability, OperationDescriptor, SecretRequest, Side};
    let ask = rtk_codec::to_vec(&SecretRequest {
        handle,
        use_name: use_name.into(),
        parameters: arguments.to_string().into_bytes(),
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
    let manifest = rtk_wasm::Manifest {
        namespace: "test.sign".into(),
        side: Side::Endpoint,
        capabilities: [
            Capability::SecretUse {
                handle,
                use_name: use_name.into(),
            },
            Capability::Output,
        ]
        .into(),
        kinds: Default::default(),
        operations: vec![OperationDescriptor {
            name: "test.sign.token".parse().unwrap(),
            export: "run".into(),
            arguments_schema: "{}".into(),
            required_rights: ["test:run".to_owned()].into(),
            op_class: rtk_types::OpClass::Act,
            effect_class: None,
            e3_stance: rtk_types::E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            external_retention: None,
            outcome_lookup: None,
            approval_required: false,
            human_ceremony: false,
            completion: Default::default(),
        }],
        state: None,
        reentrant: false,
        output_destinations: ["request-result".to_owned()].into(),
        log_destinations: Default::default(),
    };
    // The registry is fixed when the daemon starts, and only its owner may let an operation with an
    // outside effect run unasked.
    drop(laptop.process.take());
    let signer = rtk_crypto::SigningKey::generate(
        &mut rand_core::OsRng,
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    let mut budgets = rtk_wasm::Budgets::default();
    budgets.invocation.wall_clock = rtk_types::DurationMs::from_secs(20);
    let provision = rtkd_core::extension::EndpointProvision {
        signer: signer.verifying_key(),
        runtime: rtk_wasm::Runtime::Wasmi,
        budgets,
        packages: vec![rtkd_core::extension::PinnedPackage {
            pin: rtk_crypto::sha256(&wasm),
            package: rtk_wasm::ExtensionPackage::sign(manifest, wasm, &signer).unwrap(),
        }],
        network: Default::default(),
    };
    support::private(
        &laptop.state.path().join("extensions.rce"),
        &rtk_codec::to_vec(&provision).unwrap(),
    );
    {
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(laptop.state.path())
            .await
            .unwrap();
        let now = runtime.endpoint().now();
        let rule = rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Anyone,
            rtk_proto::ConsentAction::Dispatch,
            rtk_proto::ConsentDecision::Allow,
            None,
            rtk_proto::ConsentScope::Global,
            Some(now.saturating_add(rtk_types::DurationMs::from_days(1))),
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
        runtime
            .endpoint()
            .configure_consent(Some(manifest), None)
            .await
            .unwrap();
    }
    laptop.restart().await;
    // The test provisions pins without a daemon.toml route. Reattach after installing the module.
    let remote: rtk_sdk::provision::RemoteBrokerProvision = rtk_codec::from_slice(
        &std::fs::read(laptop.state.path().join("remote-broker.rce")).unwrap(),
    )
    .unwrap();
    completed(
        laptop
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.endpoint),
                display_name: None,
            })
            .await,
    );
    reports(laptop, CustodianClass::Sc1).await;

    let own = laptop.public_bootstrap().identity.certificate.statement;
    let rights = [
        "test:run",
        "ext:install",
        "ext:grant:secret-use",
        "ext:grant:output",
    ];
    completed(
        laptop
            .call::<ops::ExtAuthorize>(&ExtensionAuthorizeRequest {
                space,
                principal: own.principal,
                rights: rights.iter().map(|right| right.parse().unwrap()).collect(),
            })
            .await,
    );
    let installed = completed(
        laptop
            .call::<ops::ExtInstall>(&ExtensionInstallRequest {
                space,
                namespace: "test.sign".into(),
            })
            .await,
    );
    let declared = format!("gate:{use_name}");
    assert!(installed.destinations.contains(&declared), "{installed:?}");
    let threads = laptop
        .call::<ops::ThreadList>(&PageRequest {
            space: Some(space),
            ..Default::default()
        })
        .await;
    let thread = completed(threads).items[0].thread;
    let soon = || {
        rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_mins(5))
    };
    let submit = async |tag: u8| {
        let input = json!({
            "space": space, "thread": thread,
            "request": rtk_types::RequestId::from_bytes([tag; 16]),
            "operation": "test.sign.token", "args": {}, "deadline": soon(),
            "wake": "none", "targets": [],
            "idempotency_key": rtk_types::RequestId::from_bytes([tag + 1; 16]),
        });
        let input = serde_json::from_value(input).unwrap();
        completed(laptop.call::<ops::RequestSubmit>(&input).await).request
    };
    let grant = async |tag: u8, capability, request| {
        let input = ExtensionGrantRequest {
            space,
            thread,
            request: rtk_types::RequestId::from_bytes([tag; 16]),
            instance: installed.instance,
            generation: installed.generation,
            principal: own.principal,
            operation: "test.sign.token".into(),
            capability,
            invocation: Some(request),
            expires_at: soon(),
            capability_ref: None,
        };
        let granted = completed(laptop.call::<ops::ExtGrant>(&input).await);
        (granted.grant.request, granted.disclosure)
    };
    let invoke = async |request, grants| {
        let input = ExtensionInvokeRequest {
            space,
            request,
            grants,
        };
        laptop.call::<ops::ExtInvoke>(&input).await.reply
    };

    let request = submit(120).await;
    let (output, _) = grant(122, ExtensionCapability::Output, request).await;
    let refused = invoke(request, vec![output]).await;
    let Reply::Reported { outcome, .. } = refused else {
        panic!("a use nobody granted: {refused:?}")
    };
    assert_eq!(outcome, rtk_types::Outcome::CapabilityAbsent);

    let request = submit(130).await;
    let (output, _) = grant(132, ExtensionCapability::Output, request).await;
    let secret = ExtensionCapability::SecretUse {
        handle,
        use_name: use_name.into(),
    };
    let (secret, disclosure) = grant(134, secret, request).await;
    assert!(disclosure.unwrap().contains("never sees the secret itself"));
    let result = match invoke(request, vec![output, secret]).await {
        Reply::Completed { result } => result,
        refused => panic!("a granted use: {refused:?}"),
    };
    assert!(result.completion.is_some(), "the request has its result");
    let output: Value = serde_json::from_slice(&result.output[0].bytes).unwrap();
    (request, output)
}

/// A custodian the laptop's own machine runs works, and is no separation: SC-3, with the reason.
/// One on another machine is SC-1 once the person's KT entry carries its statement, and only then
/// takes the key and signs. What the desk takes back ends there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_keeps_a_signing_key_on_another_machine() {
    journey("machine").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_pkcs11() {
    journey("pkcs11").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_secret_service() {
    journey("secret-service").await;
}

async fn journey(driver: &str) {
    // Each guest reserves 4 GiB. Keep only one alive at a time.
    static GUEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guest = GUEST.lock().await;
    if let Some(reason) = guest::unavailable() {
        assert!(
            std::env::var_os("RTK_ALLOW_SKIP_GUEST").is_some_and(|value| value == "1"),
            "a separate machine needs a guest: {reason}"
        );
        eprintln!("skipped, SC-1 is unproven in this run: {reason}");
        return;
    }
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let rtkd = desk.binary.clone();

    // ---- On the laptop's own machine: every key and statement is right, and it is SC-3 ----
    let (home, state) = (
        rtk_testkit::private_tempdir().unwrap(),
        rtk_testkit::private_tempdir().unwrap(),
    );
    let (serving, connected) =
        tokio::task::block_in_place(|| remote::beside(&rtkd, home.path(), state.path()));
    let reason = connected["reason"].as_str().unwrap_or_default();
    assert!(connected["reached"] == true, "{connected}");
    assert!(reason.contains("runs on this machine"), "{connected}");
    let laptop = Daemon::resume_binary_with_failpoints(state, rtkd.clone(), None).await;
    let classes = reports(&laptop, CustodianClass::Sc3).await;
    let guidance = classes.s2_guidance.unwrap_or_default();
    assert!(guidance.contains("runs on this machine"), "{guidance}");
    drop(laptop);
    drop(serving);

    // ---- On another machine ----
    let machine = tokio::task::block_in_place(|| remote::Machine::start(&rtkd, BEHIND, driver));
    assert_eq!(machine.status["key_source"], driver);
    assert_eq!(machine.status["basis"], "declared");
    assert_eq!(machine.status["states"], "SC-3", "{}", machine.status);
    let state = rtk_testkit::private_tempdir().unwrap();
    provision(&desk, state.path());
    let connected = tokio::task::block_in_place(|| machine.connect(&rtkd, state.path()));
    assert_eq!(
        connected["custodian_key"], machine.status["custodian_key"],
        "both screens show one custodian"
    );
    let reason = connected["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("key-transparency entry yet"), "{connected}");
    let mut laptop = Daemon::resume_binary_with_failpoints(state, rtkd.clone(), None).await;
    joins(&desk, &mut laptop).await;
    let classes = reports(&laptop, CustodianClass::Sc1).await;
    assert_eq!(classes.construction_id.as_deref(), Some("remote-use-api"));
    assert!(!laptop.state.path().join("custodian").exists());

    // ---- The desk puts the key there, and the laptop signs with it ----
    let mut random = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    // A seed that is text, so that it is found wherever it is kept as it was typed.
    let seed = zeroize::Zeroizing::new(data_encoding::HEXLOWER.encode(&random).into_bytes());
    let key = ed25519_dalek::SigningKey::from_bytes(seed.as_slice().try_into().unwrap());
    let (handle, proposal) = puts_on_the_laptop(&desk, &laptop, &seed, |metadata| {
        let mut documented = documented_key();
        for own in ["space", "recipients", "value_len"] {
            documented[own] = metadata[own].take();
        }
        documented["policy"]["expiry"] = metadata["policy"]["expiry"].take();
        *metadata = documented;
    })
    .await;
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let sealed_to: Vec<_> = policy
        .recipients
        .iter()
        .map(|recipient| data_encoding::HEXLOWER.encode(&recipient.custodian.0))
        .collect();
    assert_eq!(
        json!(sealed_to),
        json!([machine.status["custodian_key"]]),
        "the phone shows the custodian whose machine shows the same key"
    );
    let space = desk.up.solo.space;
    let verifying = key.verifying_key();
    let signed = async |via_api| {
        let used = signs(&laptop, space, handle, via_api).await;
        assert_eq!(used["status"], "completed", "{used}");
        let token = used["result"]["output"]["token"].as_str().unwrap();
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let signature = data_encoding::BASE64URL_NOPAD
            .decode(signature.as_bytes())
            .unwrap();
        verifying
            .verify_strict(
                signed.as_bytes(),
                &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
            )
            .expect("the key on the other machine signed it");
    };
    signed(false).await;

    // ---- The clocks of two machines never agree, and only one far off stops a use ----
    let set_clock = |ahead| tokio::task::block_in_place(|| machine.set_clock(ahead));
    set_clock(400);
    signed(true).await;
    set_clock(-120_000);
    let refused = signs(&laptop, space, handle, false).await;
    assert_eq!(refused["outcome"], "policy-input-stale", "{refused}");
    let reason = refused["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("clocks of this machine"), "{refused}");
    set_clock(400);
    signed(true).await;

    // ---- An extension signs with it under a grant of that use, and is handed the token alone ----
    if driver == "machine" {
        let token = signed_by_an_extension(&mut laptop, space, handle).await;
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let signature = data_encoding::BASE64URL_NOPAD
            .decode(signature.as_bytes())
            .unwrap();
        verifying
            .verify_strict(
                signed.as_bytes(),
                &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
            )
            .expect("the key on the other machine signed it for the extension");
    }

    // ---- Nothing the laptop keeps holds it ----
    let scanner = CanaryScanner::new([Canary::new(seed.to_vec()).unwrap()]).unwrap();
    secret::scan_endpoint(&scanner, laptop.process.as_ref().unwrap().child.id());

    // ---- And it signs nothing more once the desk took it back ----
    let get = json!({ "handle": handle }).to_string();
    let revoked = rtk(&desk.daemon, &["secret", "revoke", "--args", &get]).await;
    assert_eq!(revoked["status"], "completed", "{revoked}");
    eventually("the end of the key on the laptop", async || {
        let reply = signs(&laptop, space, handle, false).await;
        if reply["outcome"] == "secret-use-denied" {
            Ok(())
        } else {
            Err(reply)
        }
    })
    .await;
    if driver == "machine" {
        let rotated = rtk(&laptop, &["custodian", "rotate"]).await;
        assert_eq!(rotated["status"], "completed", "{rotated}");
        let key = &rotated["result"]["key"];
        assert_ne!(key, &machine.status["custodian_key"]);
        tokio::task::block_in_place(|| machine.restart_after_rotation(key));
    }
    drop(laptop.process.take());
    let found = scanner.scan_dir(laptop.state.path()).unwrap();
    assert!(found.is_empty(), "in the laptop's files: {found:?}");
    drop(laptop);
    desk.stop().await;
    tokio::task::block_in_place(|| machine.stop());
    if driver == "machine" {
        remote::write_proof(&rtkd);
    }
}

/// PRD §7.11. The machine marks and separate operators are simulated. The daemon, both CLI invocations,
/// TLS gate, local ingest, separate confirmation and signing adapter all run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_entry_at_the_remote_custodian() {
    let unrelated = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &unrelated).await;
    let rtkd = desk.binary.clone();
    let cli = support::binary("rtk-cli", "rtk").await;
    let mut metadata = documented_key();
    metadata["origin"] = "import".into();
    metadata["space"] = json!(desk.up.solo.space);
    metadata["recipients"] = json!([desk.up.principal]);
    metadata["policy"]["expiry"] = json!(
        rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_days(1))
    );
    let plan = async |daemon: &Daemon| {
        rtk(
            daemon,
            &[
                "secret",
                "put",
                "--at-custodian",
                "--metadata",
                &metadata.to_string(),
            ],
        )
        .await
    };
    let local = plan(&desk.daemon).await;
    assert_eq!(local["outcome"], "capability-absent", "{local}");

    drop(desk.daemon.process.take());
    let state = desk.daemon.state.path();
    let directory = rtk_testkit::private_tempdir().unwrap();
    let (home, port, answer, owner) =
        tokio::task::block_in_place(|| remote::placed(&rtkd, directory.path(), state));
    // The remote custodian alone may connect to the fixture's credential destination.
    std::fs::copy(
        state.join("custodian-network.rce"),
        home.join("custodian-network.rce"),
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = home.clone();
    let serving = tokio::spawn(async move {
        rtkd_core::custody::remote_host::serve_fixture(&server, async {
            let _ = stopped.await;
        })
        .await
    });
    eventually("the custodian listener", async || {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            Ok(())
        } else {
            Err(json!({"server_stopped": serving.is_finished()}))
        }
    })
    .await;
    let connected = tokio::task::block_in_place(|| {
        remote::step(
            &rtkd,
            &[
                "connect",
                "--owner",
                &owner,
                "--code",
                answer["code"].as_str().unwrap(),
            ],
            state,
            answer["handover"].as_str(),
        )
    });
    assert_eq!(connected["reached"], true, "{connected}");
    desk.restart(None).await;
    reports(&desk.daemon, CustodianClass::Sc1).await;
    // An agent talks to the same metadata-only operation. No sending to a
    // different device or supplying a value as a JSON field.
    let mut request = json!({"source":"custodian", "metadata":metadata});
    request["metadata"]["origin"] = "import-from-device".into();
    let refused = desk
        .daemon
        .call::<ops::SecretPut>(&serde_json::from_value(request.clone()).unwrap())
        .await;
    assert!(matches!(
        refused.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    request["metadata"]["origin"] = "import".into();
    request["value"] = Value::Null;
    assert!(serde_json::from_value::<SecretPutRequest>(request).is_err());
    let prepared = plan(&desk.daemon).await;
    assert_eq!(prepared["status"], "completed", "{prepared}");
    let result = &prepared["result"];
    assert!(result.get("custodian_socket").is_none());
    let proposal = serde_json::from_value(result["proposal"].clone()).unwrap();
    let view = completed(
        desk.daemon
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let proposal = view.proposal.decode().unwrap();
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let handle = policy.handle;

    let mut random = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let seed = zeroize::Zeroizing::new(data_encoding::HEXLOWER.encode(&random).into_bytes());
    let key = ed25519_dalek::SigningKey::from_bytes(seed.as_slice().try_into().unwrap());
    let scanner = CanaryScanner::new([Canary::new(seed.to_vec()).unwrap()]).unwrap();
    let file = home.join("seed");
    let enter = |id: &str| {
        let answer = std::process::Command::new(&cli)
            .env_clear()
            .args(["--json", "--state-dir"])
            .arg(&home)
            .args(["secret", "put", "--entry", id, "--value-file"])
            .arg(&file)
            .output()
            .unwrap();
        for bytes in [&answer.stdout, &answer.stderr] {
            assert!(
                !bytes
                    .windows(seed.len())
                    .any(|chunk| chunk == seed.as_slice())
            );
        }
        let reply: Value = serde_json::from_slice(&answer.stdout).unwrap();
        reply["reply"].clone()
    };
    let other = rtk_types::RequestId::from_bytes([0; 16]).to_string();
    assert_eq!(enter(&other)["outcome"], "not-found");
    let entry = result["entry"].as_str().unwrap();
    let too_long = std::process::Command::new(&cli)
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(home.join("a".repeat(110)))
        .args(["secret", "put", "--entry", entry, "--preview"])
        .output()
        .unwrap();
    let refused: Value = serde_json::from_slice(&too_long.stdout).unwrap();
    assert_eq!(refused["reply"]["outcome"], "malformed", "{refused}");
    assert!(
        refused["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("shorter --state-dir")
    );
    let preview = std::process::Command::new(&cli)
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(&home)
        .args(["secret", "put", "--entry", entry, "--preview"])
        .output()
        .unwrap();
    let preview: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(preview["proposal"], result["proposal"], "{preview}");
    assert_eq!(preview["import"]["policy"], json!(policy));
    assert_eq!(preview["import"]["value_len"], seed.len());
    std::fs::write(&file, &seed[..seed.len() - 1]).unwrap();
    assert_eq!(enter(entry)["outcome"], "malformed");
    std::fs::write(&file, &*seed).unwrap();
    check_reconnected_upload(&cli, &file, entry, &preview["import"]).await;
    let pending = enter(entry);
    assert_eq!(
        pending["outcome"], "imported, pending-activation",
        "{pending}"
    );
    let reason = pending["reason"].as_str().unwrap();
    let expires: rtk_types::Timestamp = serde_json::from_value(result["expires"].clone()).unwrap();
    assert!(reason.contains("backup"));
    assert!(reason.contains(&format!("\nExpires by {}", expires.rfc3339())));
    assert!(!reason.contains("generate") && !reason.contains("exchange"));
    assert_eq!(pending["proposal_id"], result["proposal"]);
    assert_eq!(enter(entry)["outcome"], "not-found");
    let space = desk.up.solo.space;
    assert_ne!(
        signs(&desk.daemon, space, handle, false).await["status"],
        "completed"
    );
    let confirmation = desk.confirm(&proposal).await;
    completed(desk.daemon.call::<ops::Confirm>(&confirmation).await);
    let used = signs(&desk.daemon, space, handle, false).await;
    assert_eq!(used["status"], "completed", "{used}");
    let (body, signature) = used["result"]["output"]["token"]
        .as_str()
        .unwrap()
        .rsplit_once('.')
        .unwrap();
    let signature = data_encoding::BASE64URL_NOPAD
        .decode(signature.as_bytes())
        .unwrap();
    key.verifying_key()
        .verify_strict(
            body.as_bytes(),
            &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
        )
        .unwrap();
    secret::scan_endpoint(&scanner, desk.daemon.process.as_ref().unwrap().child.id());
    external_use_by_extension(&mut desk, &home, &cli, &unrelated).await;
    desk.stop().await;
    assert!(
        scanner
            .scan_dir(desk.daemon.state.path())
            .unwrap()
            .is_empty()
    );
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}

/// §16.1, §10.3. A credential-bearing call is the invocation's own effect. A second
/// secret.use request would leave the extension without the signed attempt for this use.
async fn external_use_by_extension(
    desk: &mut secret::Fixture,
    home: &std::path::Path,
    cli: &std::path::Path,
    credential: &Canary,
) {
    let metadata = desk.metadata(credential.value().len(), |_| {});
    let prepared = rtk(
        &desk.daemon,
        &[
            "secret",
            "put",
            "--at-custodian",
            "--metadata",
            &metadata.to_string(),
        ],
    )
    .await;
    assert_eq!(prepared["status"], "completed", "{prepared}");
    let entry = prepared["result"]["entry"].as_str().unwrap();
    let file = home.join("credential");
    support::private(&file, credential.value());
    let typed = std::process::Command::new(cli)
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(home)
        .args(["secret", "put", "--entry", entry, "--value-file"])
        .arg(file)
        .output()
        .unwrap();
    let reply: Value = serde_json::from_slice(&typed.stdout).unwrap();
    assert_eq!(reply["reply"]["outcome"], "imported, pending-activation");
    let proposal = serde_json::from_value(prepared["result"]["proposal"].clone()).unwrap();
    let view = completed(
        desk.daemon
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let proposal = view.proposal.decode().unwrap();
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let confirmation = desk.confirm(&proposal).await;
    completed(desk.daemon.call::<ops::Confirm>(&confirmation).await);
    let space = desk.up.solo.space;
    let id = policy.handle.to_string();
    let id = id.strip_prefix("secret:").unwrap();
    let args = json!({"request": {
        "method": "GET", "path": "/resource",
        "headers": {"authorization": format!("Bearer {id}")},
    }});
    let (request, output) =
        extension_use(&mut desk.daemon, space, policy.handle, "contained-0", args).await;
    assert_eq!(output["status"], 200);
    assert_eq!(desk.api.authorized(), 1);
    let (runtime, client) = desk.offline().await;
    let runner = rtk_sdk::EffectRunner::new(runtime.endpoint().clone());
    let attempts = runner.attempt_records(space, request).await.unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].statement.request_id, request);
    assert_eq!(
        attempts[0].statement.claim_generation,
        rtk_types::Generation(1)
    );
    client.stop().await.unwrap();
}

/// PRD §17.5, §17.6: the operator of a custodian on another machine names one bridge there. The
/// bridge's own principal proposes its credential, the operator reads at the custodian whose it is
/// and where it goes, types it there, and confirms it on the bridge's second device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridges_credential_is_typed_at_its_remote_custodian() {
    let unrelated = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &unrelated).await;
    let rtkd = desk.binary.clone();
    let cli = support::binary("rtk-cli", "rtk").await;
    drop(desk.daemon.process.take());
    let state = desk.daemon.state.path();
    let directory = rtk_testkit::private_tempdir().unwrap();
    let principal = desk.up.principal.to_string();
    let named = |principal: &str| {
        [
            "bridge",
            "--platform",
            "slack",
            "--principal",
            principal,
            "--account",
            "TEAM",
            "--destination",
            "https://slack.com",
            "--destination",
            "https://files.slack.com",
        ]
        .map(str::to_owned)
    };
    let (home, port, answer, owner) = tokio::task::block_in_place(|| {
        let placed = remote::placed(&rtkd, directory.path(), state);
        let words = named(&principal);
        let words: Vec<_> = words.iter().map(String::as_str).collect();
        let set = remote::step(&rtkd, &words, &placed.0, None);
        assert_eq!(set["bridge"]["principal"], json!(desk.up.principal));
        placed
    });
    // Another bridge gets a custodian of its own.
    let other = rtk_types::PrincipalId::from_bytes([9; 16]).to_string();
    let refused = std::process::Command::new(&rtkd)
        .env_clear()
        .arg("remote-custodian")
        .args(named(&other))
        .arg("--state-dir")
        .arg(&home)
        .output()
        .unwrap();
    assert!(!refused.status.success());

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = home.clone();
    let serving = tokio::spawn(async move {
        rtkd_core::custody::remote_host::serve_fixture(&server, async {
            let _ = stopped.await;
        })
        .await
    });
    eventually("the custodian listener", async || {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .map(drop)
            .map_err(|_| json!({"server_stopped": serving.is_finished()}))
    })
    .await;
    let connected = tokio::task::block_in_place(|| {
        remote::step(
            &rtkd,
            &[
                "connect",
                "--owner",
                &owner,
                "--code",
                answer["code"].as_str().unwrap(),
            ],
            state,
            answer["handover"].as_str(),
        )
    });
    assert_eq!(connected["reached"], true, "{connected}");
    desk.restart(None).await;
    reports(&desk.daemon, CustodianClass::Sc1).await;

    let mut random = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let token = zeroize::Zeroizing::new(data_encoding::HEXLOWER.encode(&random).into_bytes());
    let mut metadata = documented_key();
    metadata["origin"] = "import".into();
    metadata["kind"] = "token".into();
    metadata["display_name"] = "the bot".into();
    metadata["space"] = json!(desk.up.solo.space);
    metadata["recipients"] = json!([desk.up.principal]);
    metadata["value_len"] = json!(token.len());
    metadata["declared_entropy_bits"] = json!(128);
    metadata["policy"]["expiry"] = json!(
        rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_days(1))
    );
    let mut plan = async |origin: &str| {
        let pin = |value: &str| json!({"kind": "enumeration", "values": [value]});
        metadata["policy"]["bound_uses"] = json!([{
            "adapter": "bridge-platform",
            "operation": "send",
            "parameters": {
                "platform": pin("slack"),
                "account": pin("TEAM"),
                "gateway": pin("https://files.slack.com"),
                "gateway_pin": pin("public"),
            },
            "charged": false,
            "twin": null,
            "destination": {"kind": "origin", "origin": origin},
            "rate": {"uses": 600, "per": 60_000},
        }]);
        rtk(
            &desk.daemon,
            &[
                "secret",
                "put",
                "--at-custodian",
                "--metadata",
                &metadata.to_string(),
            ],
        )
        .await
    };
    let elsewhere = plan("https://elsewhere.example").await;
    assert_eq!(elsewhere["outcome"], "policy-denied", "{elsewhere}");
    let prepared = plan("https://slack.com").await;
    assert_eq!(prepared["status"], "completed", "{prepared}");
    let entry = prepared["result"]["entry"].as_str().unwrap();
    let proposal = serde_json::from_value(prepared["result"]["proposal"].clone()).unwrap();

    let file = home.join("bot-token");
    std::fs::write(&file, &*token).unwrap();
    let typed = std::process::Command::new(&cli)
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(&home)
        .args(["secret", "put", "--entry", entry, "--value-file"])
        .arg(&file)
        .output()
        .unwrap();
    let told = String::from_utf8(typed.stderr).unwrap();
    for part in [
        "slack bridge",
        &principal,
        &desk.up.solo.space.to_string(),
        "To send: https://slack.com, account \"TEAM\", gateway \"https://files.slack.com\"",
    ] {
        assert!(told.contains(part), "{part}: {told}");
    }
    let reply: Value = serde_json::from_slice(&typed.stdout).unwrap();
    assert_eq!(
        reply["reply"]["outcome"], "imported, pending-activation",
        "{reply}"
    );
    let view = completed(
        desk.daemon
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let proposal = view.proposal.decode().unwrap();
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let handle = policy.handle.to_string();
    let confirmation = desk.confirm(&proposal).await;
    completed(desk.daemon.call::<ops::Confirm>(&confirmation).await);
    let held = rtk(&desk.daemon, &["secret", "get", &handle]).await;
    assert_eq!(held["status"], "completed", "{held}");
    desk.stop().await;
    let scanner = CanaryScanner::new([Canary::new(token.to_vec()).unwrap()]).unwrap();
    assert!(
        scanner
            .scan_dir(desk.daemon.state.path())
            .unwrap()
            .is_empty()
    );
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}

/// Exercise the CLI against a local IPC peer that changes the policy between
/// previews, then one that keeps it but refuses the value on entropy grounds.
async fn check_reconnected_upload(
    cli: &std::path::Path,
    file: &std::path::Path,
    entry: &str,
    preview: &Value,
) {
    use rtk_custodian::protocol::{EntryPreview, IngestAnswer};
    use std::io::Write;

    let home = rtk_testkit::private_tempdir().unwrap();
    let socket = home.path().join("remote-custodian/entry.sock");
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
    let (tokens, _) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
    let listener = rtk_ipc::IpcListener::bind(
        &socket,
        rtk_ipc::PeerAuthorization::for_current_user(tokens),
    )
    .await
    .unwrap();
    rtk_crypto::private_fs::create(socket.with_extension("token"))
        .unwrap()
        .write_all(&*seed)
        .unwrap();

    for changed in [true, false] {
        let mut plan: EntryPreview = serde_json::from_value(preview.clone()).unwrap();
        let peer = async {
            for second in [false, true] {
                let mut stream = listener
                    .accept()
                    .await
                    .unwrap()
                    .authenticate()
                    .await
                    .unwrap();
                stream.recv().await.unwrap();
                if second && changed {
                    plan.policy.expires = plan.expires;
                }
                stream
                    .send(&rtk_codec::to_vec(&plan).unwrap())
                    .await
                    .unwrap();
                let bytes = stream.recv_secret(plan.value_len as usize).await;
                if !second || changed {
                    assert!(bytes.is_err(), "no value before checking the second policy");
                } else {
                    assert_eq!(bytes.unwrap().len() as u64, plan.value_len);
                    let refusal = IngestAnswer::Refused(rtk_types::Outcome::BoundViolated {
                        parameter: rtk_types::Param::QL,
                    });
                    stream
                        .send(&rtk_codec::to_vec(&refusal).unwrap())
                        .await
                        .unwrap();
                }
            }
        };
        let mut command = tokio::process::Command::new(cli);
        command
            .env_clear()
            .kill_on_drop(true)
            .args(["--json", "--state-dir"])
            .arg(home.path())
            .args(["secret", "put", "--entry", entry, "--value-file"])
            .arg(file);
        let ((), output) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            tokio::join!(peer, command.output())
        })
        .await
        .unwrap();
        let reply: Value = serde_json::from_slice(&output.unwrap().stdout).unwrap();
        let reason = reply["reply"]["reason"].as_str().unwrap();
        assert!(reason.contains(if changed {
            "plan changed"
        } else {
            "stronger value"
        }));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custody_outage_retries_remote_files_without_local_fallback() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let home = rtk_testkit::private_tempdir().unwrap();
    let state = rtk_testkit::private_tempdir().unwrap();
    let (_serving, connected) =
        tokio::task::block_in_place(|| remote::beside(&rtkd, home.path(), state.path()));
    assert_eq!(connected["reached"], true);
    let certificate = state.path().join("remote-custodian/authority.der");
    let unavailable = home.path().join("unavailable.der");
    std::fs::rename(&certificate, &unavailable).unwrap();
    let daemon = Daemon::resume_binary(state, rtkd).await;
    let (_, report) = daemon.cli(&["doctor"], None).await;
    assert!(report["reply"]["result"]["secrets_unavailable"].is_string());
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    std::fs::rename(unavailable, certificate).unwrap();
    eventually("the configured custodian answers again", async || {
        let status = completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await);
        assert!(!status.running.contains(&DaemonRole::Custodian));
        if let Some(why) = status.secrets_unavailable {
            return Err(json!(why));
        }
        completed(
            daemon
                .call::<ops::CustodianGet>(&CustodianKeyRequest::default())
                .await,
        );
        Ok(())
    })
    .await;
    assert!(!daemon.state.path().join("custodian").exists());
}
