//! Installed R1 custody (§7.11, §17.5). Only curl runs for the delegate. The other
//! participant signs a fresh webhook and gives its verification key to the gateway.
use crate::{common, group, sdk};
#[cfg(windows)]
use crate::{installed_service::Operator, proof::Proof};
use rtk_crypto::{KeyClass, KeyStore, OsRng, SigningKey, rand_core::RngCore};
use rtk_env::{Clock, SystemClock};
use rtk_proto::{CustodianRecipient, IngestOrigin, IngestRequest, Signed};
use rtk_sdk::{
    BrokerClient,
    services::{
        custodian::{
            self,
            protocol::{CreatorContext, CustodianIdentity, IngestAnswer, ValueSource},
        },
        secrets::{
            self,
            budget::{BudgetMode, BudgetPolicy, Rate},
            policy::{
                Acknowledgments, ParameterRule, PolicyCredential, Recipient, Reveal, UseClause,
                UseForm, UsePolicy,
            },
        },
    },
};
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::{
    CustodianClass, DurationMs, EffectClass, Generation, LineageId, MraClass, PrincipalId,
    RequestId, SecretHandleId, SecretKind, SpaceId, UseClass,
};
use sdk::{Member, WAIT, eventually};
use serde_json::{Value, json};
use std::{fs, io::Write, path::Path, process::Command, time::Duration};
#[cfg(unix)]
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt, chown},
    process::Stdio,
};
use zeroize::Zeroizing;
#[cfg(windows)]
fn admin(action: &str) -> Command {
    let mut c = Command::new(PROGRAM);
    c.arg("service")
        .arg(rtkd_core::service::Service::Gateway.state())
        .arg(action);
    c
}
#[path = "../../../rtk-sdk/tests/common/gifts.rs"]
mod gifts;

pub const PROOF: &str = "curl as the operator's agent distinguishes a signed webhook from a changed one through the installed gateway. Neither that account nor another can read the gateway's keys or custodian store. Weakened separation withdraws SC-2 live and at restart";
#[cfg(unix)]
const ACCOUNT: &str = "rtk-gateway";
#[cfg(unix)]
const STATE: &str = "/var/lib/rtk-gateway";
#[cfg(unix)]
const PROGRAM: &str = "/opt/ratatoskr/rtk-gateway";
#[cfg(windows)]
const PROGRAM: &str = r"C:\Program Files\Ratatoskr\rtk-gateway.exe";
const USE: &str = "bound:webhook-verify:verify";

#[cfg(unix)]
fn command(user: &str, program: &str) -> Command {
    #[cfg(target_os = "linux")]
    {
        crate::system_install::as_user(crate::system_install::uid(user), program)
    }
    #[cfg(target_os = "macos")]
    {
        crate::proof::as_user(user, Path::new(program))
    }
}

#[cfg(unix)]
fn stage(name: &str, bytes: &[u8]) {
    let state = Path::new(STATE);
    let path = state.join(name);
    let mut f = rtk_crypto::private_fs::create(&path).unwrap();
    f.write_all(bytes).unwrap();
    let owner = fs::metadata(state).unwrap();
    chown(path, Some(owner.uid()), Some(owner.gid())).unwrap();
}

fn provision(
    member: &Member,
    pki: &sdk::Pki,
    env: &common::Env,
    broker: &common::TestBroker,
) -> String {
    let snapshot = sdk::process::snapshot(member, pki.now());
    #[cfg(unix)]
    let state = Path::new(STATE);
    #[cfg(windows)]
    let staging = rtk_testkit::private_tempdir().unwrap();
    #[cfg(windows)]
    let state = staging.path();
    #[cfg(windows)]
    let stage = |name: &str, bytes: &[u8]| {
        rtk_crypto::private_fs::create(state.join(name))
            .unwrap()
            .write_all(bytes)
            .unwrap();
    };
    #[cfg(windows)]
    rtk_crypto::private_fs::directory(state.join("endpoint-keys")).unwrap();
    #[cfg(unix)]
    {
        let keys = state.join("endpoint-keys");
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        let owner = fs::metadata(state).unwrap();
        chown(&keys, Some(owner.uid()), Some(owner.gid())).unwrap();
    }
    for (source, dest) in [
        ("machine-key", "endpoint-keys/machine.key"),
        ("keys", "endpoint-keys/keys"),
        ("keys.params", "endpoint-keys/keys.params"),
        ("endpoint.db", "endpoint.db"),
    ] {
        stage(
            dest,
            &Zeroizing::new(fs::read(snapshot.path().join(source)).unwrap()),
        );
    }
    let connection = group::broker_enrollment::connection(env, broker, pki);
    stage("connection.toml", connection.to_toml().unwrap().as_bytes());
    let cert = env.ca.issue_localhost();
    stage("server.crt", cert.cert_pem().as_bytes());
    stage("server.key", cert.key_pem().as_bytes());
    let listen = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let origin = format!("https://{listen}");
    stage("staged.json",&serde_json::to_vec(&json!({
        "listen":listen,"origin":origin,"state":state,"connection":state.join("connection.toml"),
        "tls_certificate":state.join("server.crt"),"tls_key":state.join("server.key")
    })).unwrap());
    let staged = state.join("staged.json");
    #[cfg(unix)]
    let mut declare = command(ACCOUNT, PROGRAM);
    #[cfg(windows)]
    let mut declare = Command::new(PROGRAM);
    assert!(
        declare
            .arg("declare")
            .arg(&staged)
            .args(["gateway test operator", "installed gateway"])
            .status()
            .unwrap()
            .success()
    );
    #[cfg(unix)]
    fs::rename(staged, state.join("gateway.json")).unwrap();
    #[cfg(windows)]
    assert!(admin("provision").arg(&staged).status().unwrap().success());
    origin
}

async fn delegate(space: SpaceId, handle: SecretHandleId) -> Zeroizing<String> {
    #[cfg(unix)]
    let state = Path::new(STATE);
    let args = rtk_api::dto::DelegateCreateRequest {
        principal: Some(PrincipalId::from_bytes([62; 16])),
        class: Some(rtk_types::DelegateClass::Gd),
        space,
        threads: vec![],
        secrets: vec![handle],
        program: None,
        services: vec![],
        assistant: None,
        rights: vec![rtk_policy::Right::new("read").unwrap()],
        expiry: SystemClock.now().saturating_add(DurationMs::from_mins(10)),
    };
    let end = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        #[cfg(unix)]
        let mut call = command(ACCOUNT, PROGRAM);
        #[cfg(unix)]
        call.arg("call").arg(state.join("gateway.json"));
        #[cfg(windows)]
        let mut call = admin("call");
        let output = call
            .args(["delegate.create", &serde_json::to_string(&args).unwrap()])
            .output()
            .unwrap();
        if output.status.success() {
            let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
            let result = &answer["reply"]["result"];
            assert_eq!(result["secrets"], json!([handle]));
            let id = result["credential_proposal"].as_str().unwrap();
            #[cfg(unix)]
            {
                let path = state.join("delegate-handoffs").join(id);
                let token = Zeroizing::new(fs::read_to_string(&path).unwrap());
                fs::remove_file(path).unwrap();
                return token;
            }
            #[cfg(windows)]
            {
                let token = admin("handoff").arg(id).output().unwrap();
                assert!(token.status.success());
                return Zeroizing::new(String::from_utf8(token.stdout).unwrap());
            }
        }
        assert!(
            tokio::time::Instant::now() < end,
            "no grant: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

struct Agent<'a> {
    #[cfg(windows)]
    proof: Proof,
    user: &'a str,
    ca: &'a Path,
    origin: &'a str,
    bearer: Zeroizing<String>,
    scanner: CanaryScanner,
    space: SpaceId,
    handle: SecretHandleId,
}

impl Agent<'_> {
    fn judge(&self, key: &[u8], request: u8, class: &str) -> Value {
        let now = SystemClock.now();
        let sent = now.as_millis() / 1000;
        let body = br#"{"built":true}"#;
        let signed = [format!("event-1.{sent}.").as_bytes(), body].concat();
        let signature = data_encoding::BASE64.encode(&rtk_crypto::hmac_sha256(key, &signed));
        let request = json!({"space":self.space,"handle":self.handle,"request":RequestId::from_bytes([request;16]),"use_name":USE,
        "args":{"parameters":{"msg_id":"event-1","timestamp":sent,"signature":format!("v1,{signature}")},"content_base64":data_encoding::BASE64.encode(body)},
        "deadline":now.saturating_add(DurationMs::from_mins(5))});
        let body = request.to_string();
        let url = format!("{}/v1/operations/secret.use", self.origin);
        let args = [
            "-q",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--include",
            "--max-time",
            "75",
            "--cacert",
            self.ca.to_str().unwrap(),
            "--header",
            "@-",
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            &body,
            &url,
        ];
        let header = Zeroizing::new(format!("Authorization: Bearer {}", self.bearer.as_str()));
        #[cfg(unix)]
        let stdout = {
            let mut child = command(self.user, "/usr/bin/curl")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(child.stdin.take().unwrap(), "{}", header.as_str()).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            output.stdout
        };
        #[cfg(windows)]
        let stdout = {
            let (ok, out, err) = self.proof.as_user(
                self.user,
                Path::new(r"C:\Windows\System32\curl.exe"),
                &args,
                &header,
            );
            assert!(ok, "{err}");
            out.into_bytes()
        };
        assert!(self.scanner.scan(&stdout).is_empty());
        let (headers, body) = std::str::from_utf8(&stdout)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("x-ratatoskr-agent-enforcement: x0")
        );
        assert!(
            headers
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&format!("x-ratatoskr-custodian: {class}"))),
            "{headers}"
        );
        serde_json::from_str(body).unwrap()
    }
}

#[cfg(unix)]
fn files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    for item in fs::read_dir(root).unwrap() {
        let item = item.unwrap();
        let kind = item.file_type().unwrap();
        if kind.is_file() {
            out.push(item.path());
        } else if kind.is_dir() {
            files(&item.path(), out);
        }
    }
}

#[cfg(unix)]
fn private(agent: &Agent<'_>, other: &str) {
    #[cfg(unix)]
    let state = Path::new(STATE);
    let mut keys = Vec::new();
    files(&state.join("endpoint-keys"), &mut keys);
    assert!(keys.len() >= 3);
    keys.push(state.join("server.key"));
    let mut held = Vec::new();
    files(
        Path::new("/var/lib/rtk-gateway-custodian/gateway"),
        &mut held,
    );
    assert!(held.len() >= 2);
    #[cfg(target_os = "linux")]
    keys.push("/etc/ratatoskr/credentials/gateway.link".into());
    #[cfg(target_os = "macos")]
    keys.push(
        format!(
            "/etc/ratatoskr/handed/{}/link",
            rtkd_core::service::Service::Gateway.launchd_label()
        )
        .into(),
    );
    for path in keys.iter().chain(&held) {
        assert!(fs::File::open(path).is_ok(), "missing {path:?}");
        for user in [agent.user, other] {
            let status = command(user, "/bin/test")
                .arg("-r")
                .arg(path)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(1), "{user} can read {path:?}");
        }
    }
    let mut public = Vec::new();
    files(state, &mut public);
    for path in public {
        assert!(agent.scanner.scan_file(path).unwrap().is_empty());
    }
}

pub async fn journey(user: &str, other: &str, #[cfg(windows)] proof: Proof) {
    let mut env = common::Env::new(common::Backend::Sqlite).await.unwrap();
    let group::Group {
        pki,
        broker,
        member,
        client,
        space,
    } = Box::pin(group::start(&mut env)).await;
    let connection = group::broker_enrollment::connection(&env, &broker, &pki);
    let sender = Box::pin(group::broker_enrollment::enroll(
        &broker,
        &pki,
        &connection,
        816,
        rtk_types::KeyCustody::PrincipalHeld,
    ))
    .await;
    let sender_client = Box::pin(group::enroll(
        &env, &broker, &pki, &member, &client, space, &sender,
    ))
    .await;
    group::allow_gifts(&member, &client, space, &sender).await;
    client.close().await;
    #[cfg(windows)]
    let evidence = admin("evidence").output().unwrap();
    #[cfg(unix)]
    let evidence = command(ACCOUNT, PROGRAM)
        .arg("installed-evidence")
        .output()
        .unwrap();
    assert!(
        evidence.status.success(),
        "{}",
        String::from_utf8_lossy(&evidence.stderr)
    );
    let (identity, digest): (CustodianIdentity, [u8; 32]) =
        serde_json::from_slice(&evidence.stdout).unwrap();
    member
        .endpoint
        .certify_custodian(
            identity.custodian_key,
            identity.statement_key,
            identity.earlier.clone(),
            CustodianClass::Sc2,
            digest,
        )
        .await
        .unwrap();
    let entry = member.endpoint.kt_entry(None, 1).await.unwrap().unwrap();
    broker
        .running
        .kt_append(rtk_kt::LookupIdentifier::Principal(member.principal), entry)
        .await;
    let origin = provision(&member, &pki, &env, &broker);
    let mut key = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *key);
    let handle = Box::pin(give(
        &pki,
        identity,
        &member,
        (&sender, &sender_client),
        space,
        &key,
    ))
    .await;
    #[cfg(windows)]
    let ca_path = {
        let path = proof.program("gateway-ca.pem");
        fs::write(&path, env.ca.cert_pem()).unwrap();
        path
    };
    #[cfg(unix)]
    let mut ca = tempfile::NamedTempFile::new_in("/tmp").unwrap();
    #[cfg(unix)]
    let ca_path = {
        ca.write_all(env.ca.cert_pem().as_bytes()).unwrap();
        ca.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))
            .unwrap();
        ca.path().to_owned()
    };
    let agent = Agent {
        #[cfg(windows)]
        proof,
        user,
        ca: &ca_path,
        origin: &origin,
        space,
        handle,
        bearer: delegate(space, handle).await,
        scanner: CanaryScanner::new([Canary::new(key.to_vec()).unwrap()]).unwrap(),
    };
    for (request, expected) in [(1, true), (2, false)] {
        let answer = agent.judge(
            if expected { key.as_slice() } else { &[7; 32] },
            request,
            "SC-2",
        );
        assert_eq!(
            answer["reply"]["result"]["output"]["valid"], expected,
            "{answer}"
        );
    }
    #[cfg(windows)]
    {
        for user in [user, other] {
            let (ok, _, _) = agent.proof.as_user(
                user,
                Path::new(PROGRAM),
                &[
                    "service",
                    rtkd_core::service::Service::Gateway
                        .state()
                        .to_str()
                        .unwrap(),
                    "evidence",
                ],
                "",
            );
            assert!(!ok);
        }
        agent.proof.gateway_isolated(&agent.scanner);
        assert_eq!(
            agent.judge(key.as_slice(), 3, "SC-2")["reply"]["result"]["output"]["valid"],
            true
        );
        agent.proof.weaken(true);
        assert_eq!(
            agent.judge(key.as_slice(), 4, "SC-3")["reply"]["outcome"],
            "unsupported-for-recipient"
        );
        agent.proof.restart_gateway();
        assert_eq!(
            agent.judge(key.as_slice(), 5, "SC-3")["reply"]["outcome"],
            "unsupported-for-recipient"
        );
        agent.proof.weaken(false);
    }
    #[cfg(unix)]
    {
        private(&agent, other);
        weakened(&agent, &key).await;
        fs::remove_file(Path::new(STATE).join("gateway.json")).unwrap();
    }
    sender_client.close().await;
    broker.stop().await;
}

// The issuer and the credential stay the same. Only the custodian's
// private directory changes, first with the gateway live and then across startup.
#[cfg(unix)]
async fn weakened(agent: &Agent<'_>, key: &[u8; 32]) {
    let root = Path::new("/var/lib/rtk-gateway-custodian");
    struct Restore<'a>(&'a Path, fs::Permissions);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            fs::set_permissions(self.0, self.1.clone()).unwrap();
        }
    }
    let _restore = Restore(root, fs::metadata(root).unwrap().permissions());
    fs::set_permissions(root, fs::Permissions::from_mode(0o750)).unwrap();
    let refused = agent.judge(key, 3, "SC-3");
    assert_eq!(refused["reply"]["outcome"], "unsupported-for-recipient");
    assert!(
        !command(ACCOUNT, PROGRAM)
            .arg("installed-evidence")
            .output()
            .unwrap()
            .status
            .success()
    );
    let config = Path::new(STATE).join("gateway.json");
    assert!(
        command(ACCOUNT, PROGRAM)
            .arg("stop")
            .arg(&config)
            .output()
            .unwrap()
            .status
            .success()
    );
    // The control listener exits as it answers stop. Both service managers
    // restart the supervisor when its released child exits.
    let end = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if command(ACCOUNT, PROGRAM)
            .arg("status")
            .arg(&config)
            .output()
            .unwrap()
            .status
            .success()
        {
            break;
        }
        assert!(tokio::time::Instant::now() < end, "gateway did not restart");
    }
    let restarted = agent.judge(key, 4, "SC-3");
    assert_eq!(restarted["reply"]["outcome"], "unsupported-for-recipient");
}

async fn give(
    pki: &sdk::Pki,
    identity: CustodianIdentity,
    recipient: &Member,
    from: (&Member, &BrokerClient),
    space: SpaceId,
    value: &[u8; 32],
) -> SecretHandleId {
    let files = rtk_testkit::private_tempdir().unwrap();
    let creator_service = custodian::Custodian::open(group::creator(pki, files.path()))
        .await
        .unwrap();
    let key = identity.custodian_key;
    let now = from.0.endpoint.now();
    let creator = from.0.principal;
    let id = 52;
    let nonce = [id; 32];
    let handle = rtk_proto::secret_handle_id(creator, &nonce).unwrap();
    let clause = UseClause {
        name: USE.into(),
        form: UseForm::Bound {
            adapter: "webhook-verify".into(),
            operation: "verify".into(),
            domain: "standard-webhooks-hmac".into(),
        },
        destination: secrets::policy::Destination::Origin {
            origin: "https://hooks.example".into(),
            identity_pin: [0; 32],
        },
        class: UseClass::Mediated(MraClass::Mra4),
        parameters: [
            ("msg_id".into(), ParameterRule::Text { max_bytes: 512 }),
            (
                "timestamp".into(),
                ParameterRule::Integer {
                    min: 0,
                    max: 17_179_869_184,
                },
            ),
            ("signature".into(), ParameterRule::Text { max_bytes: 2048 }),
            (
                "content_sha256".into(),
                ParameterRule::Text { max_bytes: 64 },
            ),
        ]
        .into(),
        effect: EffectClass::E1,
        charged: false,
        response_alphabet: secrets::ledger::Charge::bits(1).unwrap(),
        rate: Some(Rate {
            count: 10,
            per: DurationMs::from_mins(1),
        }),
        twin: None,
    };
    let policy = UsePolicy {
        handle,
        lineage: LineageId::from_bytes([id; 16]),
        creator,
        generation: Generation(1),
        evidence: secrets::custody::CapabilityEvidence {
            kind: SecretKind::MacKey,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        },
        recipients: vec![Recipient {
            principal: recipient.principal,
            agent: false,
            custodian: key.into(),
        }],
        uses: vec![clause],
        relay: None,
        depth: 0,
        budget: BudgetPolicy {
            carry: None,

            mode: BudgetMode::None,
            count: None,
            slices: vec![],
        },
        expires: now.saturating_add(DurationMs::from_hours(2)),
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reveal_equivalent: true,
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: Some(16),
        revocation_freshness: rtk_types::defaults::REVOCATION_FEED_FRESHNESS,
    };
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *seed);
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&seed);
    let context = CreatorContext {
        principal: creator,
        root: issuer.root().unwrap(),
        source: ValueSource::Stdin,
        unconfined_same_user_agent: false,
    };
    let holder = SigningKey::generate(&mut OsRng, KeyClass::Session);
    let token = PolicyCredential::mint(
        policy.clone(),
        &issuer,
        holder.verifying_key().to_bytes(),
        now,
        now.saturating_add(DurationMs::from_mins(30)),
        &mut OsRng,
    )
    .unwrap()
    .token()
    .to_bytes();
    let request = IngestRequest {
        space,
        display_name: "Webhook verifier".into(),
        kind: SecretKind::MacKey,
        origin: IngestOrigin::Import,
        declared_entropy_bits: Some(256),
        policy: custodian::PolicyBundle {
            policy: policy.clone(),
            root: None,
            relays: vec![],
            token,
            grant: None,
            activation: None,
            grants: vec![],
        }
        .encode()
        .unwrap(),
        recipients: vec![CustodianRecipient {
            principal: recipient.principal,
            device: recipient.device,
            custodian_key: key,
        }],
        value_len: 32,
    };

    let answer = creator_service
        .put(&context, request, Zeroizing::new(value.to_vec()))
        .await;
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{answer:?}"
    );
    let grant = Signed::sign(
        secrets::policy::ControllerGrant {
            kind: secrets::policy::ControllerGrantKind::PassThrough,
            creator,
            handle,
            generation: Generation(1),
            recipient: recipient.principal,
            destination: policy.uses[0].destination.clone(),
            use_name: USE.into(),
            expires: policy.expires,
            acknowledgment: "acknowledged: reveal-equivalent".into(),
        },
        &sdk::controller_key(creator),
    )
    .unwrap();
    let grants = vec![grant];
    let device = from
        .0
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: rtk_types::ProposalId::from_bytes([id; 16]),
            class: rtk_proto::CeremonyClass::SecretActivation,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: custodian::ingest::activation_grant_digest(&policy, &grants),
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: from.0.device,
            confirmed_at: now,
        },
        &device,
    )
    .unwrap();
    let answer = creator_service
        .activate(
            &context,
            handle,
            &confirmation,
            &device.verifying_key(),
            &grants,
        )
        .await;
    let IngestAnswer::Sealed { mut payload, .. } = answer else {
        panic!("activation failed: {answer:?}")
    };
    let mut bundle = custodian::PolicyBundle::decode(&payload.policy).unwrap();
    bundle.activation = Some(confirmation);
    bundle.grants = grants;
    payload.policy = bundle.encode().unwrap();
    payload.authority = Some(
        from.0
            .endpoint
            .sign_secret_authority(
                nonce,
                Generation(1),
                space,
                IngestOrigin::Import,
                *context.root.as_bytes(),
            )
            .await
            .unwrap(),
    );
    gifts::post(from, space, payload).await;
    handle
}
