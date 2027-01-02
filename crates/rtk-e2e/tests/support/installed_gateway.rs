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
use rtk_testkit::credential_api::CredentialApi;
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

pub const PROOF: &str = "curl as the operator's agent distinguishes a signed webhook from a changed one through the installed gateway. Neither that account nor another can read the gateway's keys or custodian store. Weakened separation withdraws SC-2 live and at restart. On Unix, repair and republication restore use";
#[cfg(unix)]
const ACCOUNT: &str = "rtk-gateway";
#[cfg(unix)]
const STATE: &str = "/var/lib/rtk-gateway";
#[cfg(unix)]
const PROGRAM: &str = "/opt/ratatoskr/rtk-gateway";
#[cfg(windows)]
const PROGRAM: &str = r"C:\Program Files\Ratatoskr\rtk-gateway.exe";
const CANCEL: &str = "bound:github-actions:cancel_run";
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
        #[cfg(unix)]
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
    // A gateway that this account enrolled has the key under this account's protection.
    #[cfg(windows)]
    {
        let key = Zeroizing::new(fs::read(snapshot.path().join("machine-key")).unwrap());
        rtk_crypto::MachineKey::protect(
            &state.join("endpoint-keys/machine.key"),
            key.as_slice().try_into().unwrap(),
        )
        .unwrap();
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

async fn delegate(space: SpaceId, handles: &[SecretHandleId]) -> Zeroizing<String> {
    #[cfg(unix)]
    let state = Path::new(STATE);
    let args = rtk_api::dto::DelegateCreateRequest {
        principal: Some(PrincipalId::from_bytes([62; 16])),
        class: Some(rtk_types::DelegateClass::Gd),
        space,
        threads: vec![],
        secrets: handles.to_vec(),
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
            let granted = result["secrets"].as_array().unwrap();
            assert_eq!(granted.len(), handles.len());
            assert!(
                handles
                    .iter()
                    .all(|handle| granted.contains(&json!(handle)))
            );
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

#[cfg(unix)]
type Pending = std::process::Child;
#[cfg(windows)]
type Pending = Vec<u8>;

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
        self.send(&request, class)
    }

    fn start(&self, request: &Value) -> Pending {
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
            // Windows' own TLS asks for a revocation list, which the test's authority doesn't keep.
            #[cfg(windows)]
            "--ssl-no-revoke",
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
        {
            let mut child = command(self.user, "/usr/bin/curl")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(child.stdin.take().unwrap(), "{}", header.as_str()).unwrap();
            child
        }
        #[cfg(windows)]
        {
            let (ok, out, err) = self.proof.as_user(
                self.user,
                Path::new(r"C:\Windows\System32\curl.exe"),
                &args,
                &header,
            );
            assert!(ok, "{err}");
            out.into_bytes()
        }
    }

    fn send(&self, request: &Value, class: &str) -> Value {
        #[cfg(unix)]
        let stdout = {
            let output = self.start(request).wait_with_output().unwrap();
            assert!(output.status.success());
            output.stdout
        };
        #[cfg(windows)]
        let stdout = self.start(request);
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
    files(Path::new("/var/lib/rtk-custodian-gateway"), &mut held);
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

/// `upgrades` runs while the gateway serves and its broker answers: only a service that serves with a
/// new version stays with it when another one does not.
pub async fn journey(
    user: &str,
    other: &str,
    #[cfg(not(target_os = "linux"))] upgrades: impl FnOnce() + Send,
    #[cfg(windows)] proof: Proof,
) {
    let mut env = common::Env::new(common::Backend::Sqlite).await.unwrap();
    let group::Group {
        pki,
        broker,
        member,
        client,
        space,
    } = Box::pin(group::start(&mut env)).await;
    let connection = group::broker_enrollment::connection(&env, &broker, &pki);
    // Pin the same broker the enrollment uses before starting the gateway.
    let pins = rtk_testkit::private_tempdir().unwrap();
    let mut install = Command::new(rtkd_core::service::own_installer().unwrap());
    install.args(["install", "--system"]);
    let mut pin = |option: &str, bytes: Vec<u8>| {
        let path = pins.path().join(option);
        fs::write(&path, bytes).unwrap();
        install
            .arg(option)
            .arg(format!("gateway={}", path.display()));
    };
    pin("--broker", rtk_codec::to_vec(&connection.broker).unwrap());
    pin("--kt-trust", rtk_codec::to_vec(&connection.kt).unwrap());
    #[cfg(target_os = "linux")]
    let (api, token) = {
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *seed);
        let token = Zeroizing::new(data_encoding::HEXLOWER.encode(seed.as_slice()));
        let api = CredentialApi::start(&env.ca, token.as_bytes()).await;
        pin(
            "--network",
            rtk_codec::to_vec(&rtkd_core::custody::NetworkProvision {
                ca: env.ca.cert_der().to_vec(),
                destinations: vec![rtkd_core::custody::PinnedDestination {
                    origin: api.origin(),
                    addresses: vec!["127.0.0.1".parse().unwrap()],
                    spki: api.spki(),
                }],
                postgres: None,
                bounds: Default::default(),
                ports: Vec::new(),
            })
            .unwrap(),
        );
        (api, token)
    };
    assert!(install.status().unwrap().success());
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
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(member.principal),
            entry.clone(),
        )
        .await;
    let origin = provision(&member, &pki, &env, &broker);
    let mut key = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *key);
    let handle = Box::pin(give(
        &pki,
        &identity,
        &member,
        (&sender, &sender_client),
        space,
        key.as_slice(),
        None,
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
    let handles = vec![handle];
    let canaries = vec![Canary::new(key.to_vec()).unwrap()];
    #[cfg(target_os = "linux")]
    let (handles, canaries) = {
        let mut handles = handles;
        handles.push(
            Box::pin(give(
                &pki,
                &identity,
                &member,
                (&sender, &sender_client),
                space,
                token.as_bytes(),
                Some(&api),
            ))
            .await,
        );
        let mut canaries = canaries;
        canaries.push(Canary::new(token.as_bytes().to_vec()).unwrap());
        (handles, canaries)
    };
    let agent = Agent {
        #[cfg(windows)]
        proof,
        user,
        ca: &ca_path,
        origin: &origin,
        space,
        handle,
        bearer: delegate(space, &handles).await,
        scanner: CanaryScanner::new(canaries).unwrap(),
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
        tokio::task::block_in_place(upgrades);
    }
    #[cfg(unix)]
    {
        private(&agent, other);
        #[cfg(target_os = "linux")]
        interrupted(&agent, handles[1], &api).await;
        weakened(&agent, &key, &sender, &sender_client, &broker, entry).await;
        #[cfg(not(target_os = "linux"))]
        tokio::task::block_in_place(upgrades);
        fs::remove_file(Path::new(STATE).join("gateway.json")).unwrap();
    }
    sender_client.close().await;
    broker.stop().await;
}

// The issuer and the credential stay the same. Only the custodian's
// private directory changes, first with the gateway live and then across startup.
#[cfg(unix)]
async fn weakened(
    agent: &Agent<'_>,
    key: &[u8; 32],
    sender: &Member,
    client: &BrokerClient,
    broker: &common::TestBroker,
    entry: rtk_kt::KtEntry,
) {
    let root = Path::new("/var/lib/rtk-custodian-gateway");
    struct Restore<'a>(&'a Path, fs::Permissions);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            fs::set_permissions(self.0, self.1.clone()).unwrap();
        }
    }
    let restore = Restore(root, fs::metadata(root).unwrap().permissions());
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
    restart(&config).await;
    let restarted = agent.judge(key, 4, "SC-3");
    assert_eq!(restarted["reply"]["outcome"], "unsupported-for-recipient");
    drop(restore);
    restart(&config).await;
    // Repair issues a new certificate. Only the journaled replacement, published
    // by the fixture's authority, can restore standing.
    assert_eq!(
        agent.judge(key, 5, "SC-3")["reply"]["outcome"],
        "unsupported-for-recipient"
    );
    sender
        .endpoint
        .sync_member_identities(client)
        .await
        .unwrap();
    let principal = entry.principal;
    let repaired = sender
        .endpoint
        .principal_kt_entry(principal, Some(entry), 2)
        .await
        .unwrap()
        .expect("missing replacement certificate");
    assert!(
        repaired
            .custodian_keys
            .iter()
            .any(|key| key.custodian_class == CustodianClass::Sc2)
    );
    broker
        .running
        .kt_append(rtk_kt::LookupIdentifier::Principal(principal), repaired)
        .await;
    restart(&config).await;
    assert_eq!(
        agent.judge(key, 6, "SC-2")["reply"]["result"]["output"]["valid"],
        true
    );
}

#[cfg(unix)]
async fn restart(config: &Path) {
    assert!(
        command(ACCOUNT, PROGRAM)
            .arg("stop")
            .arg(config)
            .output()
            .unwrap()
            .status
            .success()
    );
    wait_ready().await;
}

#[cfg(unix)]
async fn wait_ready() {
    let config = Path::new(STATE).join("gateway.json");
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
}

#[cfg(target_os = "linux")]
async fn interrupted(agent: &Agent<'_>, handle: SecretHandleId, api: &CredentialApi) {
    use crate::system_install::{pid, systemctl};
    const GATEWAY: &str = "rtkd-gateway.service";
    const CUSTODIAN: &str = "rtkd-custodian-gateway.service";
    let request = |id: u8| {
        json!({"space":agent.space,"handle":handle,"request":RequestId::from_bytes([id;16]),"use_name":CANCEL,
        "args":{"parameters":{"owner":"acme","repo":"widgets","run_id":42}},
        "deadline":SystemClock.now().saturating_add(DurationMs::from_mins(5))})
    };
    // Each interrupted call spends one of the three uses. The fourth must never leave custody.
    for (index, target) in ["gateway", "supervisor", "custodian"]
        .into_iter()
        .enumerate()
    {
        systemctl(&["reset-failed", GATEWAY, CUSTODIAN]);

        let unit = if target == "custodian" {
            CUSTODIAN
        } else {
            GATEWAY
        };
        let previous = pid(unit);
        let victim = if target == "gateway" {
            // The service has a single released child. Check its executable before signalling.
            let supervisor = &previous;
            let children =
                fs::read_to_string(format!("/proc/{supervisor}/task/{supervisor}/children"))
                    .unwrap();
            let child = children.trim().to_owned();
            assert_eq!(
                fs::read_link(format!("/proc/{child}/exe")).unwrap(),
                Path::new(PROGRAM)
            );
            child
        } else {
            previous.clone()
        };
        let victim = victim.parse::<i32>().unwrap();
        assert!(victim > 1);
        let body = request(7 + index as u8);
        api.hold_completion();
        let mut pending = agent.start(&body);
        let started = tokio::time::Instant::now();
        if tokio::time::timeout(WAIT, api.completion_accepted())
            .await
            .is_err()
        {
            let at_timeout = pending.try_wait().unwrap();
            api.release_completion();
            let output = pending.wait_with_output().unwrap();
            assert!(agent.scanner.scan(&output.stdout).is_empty());
            let response = String::from_utf8_lossy(&output.stdout);
            let (headers, body) = response.split_once("\r\n\r\n").unwrap_or_default();
            let answer = serde_json::from_str::<Value>(body).unwrap_or_default();
            panic!(
                "before killing {target}: destination did not accept cancellation within {WAIT:?} \
                 (authorized {}, refused {}). curl at timeout: {at_timeout:?}, after {:?}: {}, {} reply: {}",
                api.authorized(),
                api.refused(),
                started.elapsed(),
                output.status,
                headers.lines().next().unwrap_or_default(),
                answer["reply"]
            );
        }
        println!(
            "before killing {target}: destination accepted cancellation after {:?}",
            started.elapsed()
        );
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(victim),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
        let end = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            let now = pid(unit);
            if now != "0"
                && now != previous
                && systemctl(&["show", "--property=ActiveState", "--value", unit]).trim()
                    == "active"
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "{target} did not restart"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        api.release_completion();
        let lost = pending.wait_with_output().unwrap();
        assert!(agent.scanner.scan(&lost.stdout).is_empty());
        if target == "custodian" {
            // A broken exchange withdraws standing. Recheck publication on startup.
            systemctl(&["restart", GATEWAY]);
        } else {
            assert!(
                !lost.status.success(),
                "{target} returned an unexpected reply"
            );
        }
        wait_ready().await;
        let replay = agent.send(&body, "SC-2");
        let reply = &replay["reply"];
        assert!(
            reply["outcome"] == "outcome-unknown"
                || (reply["status"] == "completed"
                    && reply["result"]["output"] == json!({"outcome":"cancel-requested"})),
            "{target}: {reply}"
        );
        assert_eq!(api.authorized(), index + 1, "{target}");
        assert_eq!(api.refused(), 0);
    }
    let exhausted = agent.send(&request(10), "SC-2");
    assert_eq!(exhausted["reply"]["outcome"], "secret-budget-exhausted");
    assert_eq!(api.authorized(), 3);
    assert_eq!(api.refused(), 0);
    systemctl(&["reset-failed", GATEWAY]);
}

async fn give(
    pki: &sdk::Pki,
    identity: &CustodianIdentity,
    recipient: &Member,
    from: (&Member, &BrokerClient),
    space: SpaceId,
    value: &[u8],
    outside: Option<&CredentialApi>,
) -> SecretHandleId {
    let files = rtk_testkit::private_tempdir().unwrap();
    let creator_service = custodian::Custodian::open(group::creator(pki, files.path()))
        .await
        .unwrap();
    let key = identity.custodian_key;
    let now = from.0.endpoint.now();
    let creator = from.0.principal;
    let id = if outside.is_some() { 53 } else { 52 };
    let nonce = [id; 32];
    let handle = rtk_proto::secret_handle_id(creator, &nonce).unwrap();
    let mut clause = UseClause {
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
    let mut budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::None,
        count: None,
        slices: vec![],
    };
    let mut kind = SecretKind::MacKey;
    if let Some(api) = outside {
        kind = SecretKind::Token;
        clause.name = CANCEL.into();
        clause.form = UseForm::Bound {
            adapter: "github-actions".into(),
            operation: "cancel_run".into(),
            domain: "ci".into(),
        };
        clause.destination = secrets::policy::Destination::Origin {
            origin: api.origin(),
            identity_pin: api.spki(),
        };
        clause.effect = EffectClass::E3;
        let fixed = |text: &str| ParameterRule::Enumeration([text.to_owned()].into());
        clause.parameters = [
            ("owner".into(), fixed("acme")),
            ("repo".into(), fixed("widgets")),
            ("run_id".into(), ParameterRule::Integer { min: 1, max: 100 }),
        ]
        .into();
        budget.mode = BudgetMode::Partitioned;
        budget.count = Some(3);
        budget.slices.push(secrets::budget::SliceGrant {
            id: secrets::SliceId([id; 16]),
            custodian: key.into(),
            size: 3,
        });
    }
    let policy = UsePolicy {
        handle,
        lineage: LineageId::from_bytes([id; 16]),
        creator,
        generation: Generation(1),
        evidence: secrets::custody::CapabilityEvidence {
            kind,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        },
        recipients: vec![Recipient {
            device: Some(recipient.device),
            principal: recipient.principal,
            agent: false,
            custodian: key.into(),
        }],
        uses: vec![clause],
        relay: None,
        depth: 0,
        budget,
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
        carry_key: None,
        leak_holders: None,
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
        display_name: policy.uses[0].name.clone(),
        kind,
        origin: IngestOrigin::Import,
        declared_entropy_bits: Some(256),
        policy: custodian::PolicyBundle {
            pair: None,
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
        value_len: value.len().try_into().unwrap(),
    };

    let answer = creator_service
        .put(&context, request, Zeroizing::new(value.to_vec()))
        .await;
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{answer:?}"
    );
    let grant = secrets::policy::SignedGrant::sign(
        secrets::policy::ControllerGrant {
            kind: secrets::policy::ControllerGrantKind::PassThrough,
            creator,
            handle,
            generation: Generation(1),
            recipient: recipient.principal,
            destination: policy.uses[0].destination.clone(),
            use_name: policy.uses[0].name.clone(),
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
