//! Secrets given to somebody else (PRD §7.11 "Import from another device", "Relaying a secret",
//! "Revoke and burn", §12.9, §4.7), through the members' daemons and a broker: a person's daemon
//! with the custodian process it supervises, and agents whose custodians are reached over mutually
//! authenticated TLS. Those run on this machine and are taken to run on another
//! ([`RemoteCustodian::assume_apart`]), except where the test is that nothing shows it. The value
//! is planted as a canary and looked for in everything the endpoints and the broker store.
#![cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "../../rtkd-core/tests/support/member_daemon.rs"]
mod member_daemon;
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

use member_daemon::Daemon;
use rtk_api::{dto::*, ops};
// The enrollment fixture installs the bridges' operations with these.
use rtk_bridges::{Platform, outbound::operation_descriptors};
use rtk_crypto::{KeyStore, OsRng};
use rtk_custodian::protocol::GateCall;
use rtk_custodian::remote::serve_remote;
use rtk_custodian::{
    CellBackend, ConformanceInput, Custodian, CustodianConfig, LedgerEvent, StoreConfig,
};
use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Payload, PrincipalKind, RelayTarget,
    Signed,
};
use rtk_sdk::{BrokerClient, Compose, JoinDecision, SpaceKind};
use rtk_secrets::custody::Conformance;
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind};
use rtk_testkit::{
    TestCa,
    canary::{Canary, CanaryScanner},
};
use rtk_types::{
    CustodianClass, DurationMs, EnforcementClass, HasOutcome, KeyCustody, MessageRef, Outcome,
    PrincipalId, RequestId, SecretHandleId, SpaceId,
};
use rtkd_core::{
    custody::{CustodianPeer, RemoteCustodian},
    process::ProcessRole,
    supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
};
use serde_json::{Value, json};
use std::{num::NonZeroUsize, path::PathBuf, sync::Arc, time::Duration};

/// How long a daemon's own rounds may take to act.
const PATIENCE: Duration = Duration::from_secs(60);

async fn eventually<F, Fut>(what: &str, mut holds: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while !holds().await {
        assert!(tokio::time::Instant::now() < deadline, "waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A custodian behind mutually authenticated TLS whose statement earned SC-1, and how a daemon
/// reaches it.
async fn separate_custodian(directory: &std::path::Path) -> (Custodian, RemoteCustodian) {
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let keys = rtk_crypto::FileKeyStore::create(
        &directory.join("keys.rce"),
        rtk_crypto::Unlock::MachineKey(&key),
        Default::default(),
        &machine,
    )
    .unwrap();
    let clock = Arc::new(rtk_env::SystemClock);
    let custodian = Custodian::open(CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: Arc::new(keys),
        clock: clock.clone(),
        network: None,
        compute: Arc::new(
            rtk_crypto::ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(16).unwrap())
                .unwrap(),
        ),
        conformance: ConformanceInput {
            issued_at: rtk_env::Clock::now(&*clock),
            facts: Conformance {
                claimed: CustodianClass::Sc1,
                signed_build_statement: true,
                kt_digest_bound: true,
                every_construction_listed: true,
                reproducible_harness_pass: true,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec!["test fixture: a custodian on another machine".into()],
        },
        cells: CellBackend::Unavailable,
        rng: Box::new(OsRng),
        gate_minted_lifetime: CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap();
    // As if somebody had verified whose keys its daemon names.
    custodian.vouch_for_recipients();
    let ca = TestCa::new();
    let (server, client) = (ca.issue_localhost(), ca.issue_client("rtkd.test"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // It serves until the test's runtime ends.
    tokio::spawn(serve_remote(
        custodian.clone(),
        listener,
        TlsIdentity::from_pkcs8(
            server.chain(),
            zeroize::Zeroizing::new(server.key_der().secret_der().to_vec()),
        )
        .unwrap(),
        TrustRoots::Private(vec![ca.cert_der()]),
        vec![SpkiPin::from_certificate(&client.chain()[0]).unwrap()],
        std::future::pending::<()>(),
    ));
    let file = |name: &str, bytes: &[u8]| -> PathBuf {
        let path = directory.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let identity = custodian.identity();
    let config = rtkd_core::config::RemoteCustodian {
        endpoint: format!("https://127.0.0.1:{port}"),
        addresses: vec!["127.0.0.1".parse().unwrap()],
        ca: file("ca.der", ca.cert_der().as_ref()),
        spki: vec![
            hex(&SpkiPin::from_certificate(&server.chain()[0]).unwrap().0),
            "17".repeat(32),
        ],
        custodian_key: hex(&identity.custodian_key.to_bytes()),
        statement_key: hex(&identity.statement_key.to_bytes()),
        client_certificate: file("client.der", client.chain()[0].as_ref()),
        client_key: file("client.key", client.key_der().secret_der()),
    };
    let remote = RemoteCustodian::connect(&config).await.unwrap();
    (custodian, remote)
}

/// A member with its daemon, whose reception of secrets runs as `rtkd run` runs it.
struct Party {
    member: sdk::Member,
    client: Arc<BrokerClient>,
    daemon: Daemon,
    state: tempfile::TempDir,
    reception: tokio::task::JoinHandle<()>,
    entry: Option<rtk_kt::KtEntry>,
}
impl Party {
    async fn start(
        world: &deployment::Deployment,
        member: sdk::Member,
        peer: Option<CustodianPeer>,
    ) -> Self {
        let client = world.client(&member).await;
        let state = rtk_testkit::private_tempdir().unwrap();
        let daemon = Daemon::start_under(
            &world.pki,
            &member,
            client.clone(),
            state.path().to_owned(),
            false,
            peer,
            None,
        )
        .await;
        let reception = tokio::spawn(daemon.context.clone().run_secret_reception());
        Self {
            member,
            client,
            daemon,
            state,
            reception,
            entry: None,
        }
    }
    fn endpoint(&self) -> &rtk_sdk::Endpoint {
        &self.member.endpoint
    }
    async fn stop(self) {
        self.daemon.context.lifecycle.shutdown.cancel();
        self.reception.await.unwrap();
        self.daemon.close().await;
        self.client.stop().await.unwrap();
    }
    /// The uses the handle shows in this party's own custody, or nothing where it holds none.
    async fn remaining(&self, handle: SecretHandleId) -> Option<u64> {
        match self
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await
            .reply
        {
            Reply::Completed { result } => result.handle.decode().unwrap().budget_remaining(),
            _ => None,
        }
    }
    async fn relay(
        &self,
        handle: SecretHandleId,
        to: PrincipalId,
        uses: u32,
        id: u8,
    ) -> Result<u64, Outcome> {
        let reply = self
            .daemon
            .call::<ops::SecretRelay>(&SecretRelayRequest {
                relay: RelayInput {
                    handle,
                    to: RelayTarget::Principal(to),
                    uses: Some(uses),
                    narrowing: None,
                    request_id: RequestId::from_bytes([id; 16]),
                },
            })
            .await
            .reply;
        match reply {
            Reply::Completed { result } => {
                Ok(result.handle.decode().unwrap().budget_remaining().unwrap())
            }
            Reply::Reported { outcome, .. } => Err(outcome),
        }
    }
}

/// Publish what each party's device certified, as its identity authority would, and let every
/// other party prove it.
async fn publish(world: &deployment::Deployment, parties: &mut [&mut Party]) {
    for index in 0..parties.len() {
        let party = &mut parties[index];
        let Some(entry) = party
            .endpoint()
            .kt_entry(party.entry.clone(), 1)
            .await
            .unwrap()
        else {
            continue;
        };
        party.entry = Some(entry.clone());
        party.member.facts.kt.push(world.pki.kt_entry(entry));
        let facts = party.member.facts.clone();
        for other in parties.iter() {
            other
                .endpoint()
                .record_principal(facts.clone())
                .await
                .unwrap();
        }
    }
}

/// A team space of `owner` with every one of `members` in it.
async fn team(world: &deployment::Deployment, owner: &Party, members: &[&Party]) -> SpaceId {
    let space = owner
        .endpoint()
        .create_space(world.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    for member in members {
        let invitation = owner
            .endpoint()
            .invite(space, member.member.principal)
            .await
            .unwrap();
        let JoinDecision::Offer(offer) = member
            .endpoint()
            .consider_invitation(invitation)
            .await
            .unwrap()
        else {
            panic!("a team invitation from the org is accepted");
        };
        let pending = owner.endpoint().admit(*offer).await.unwrap();
        owner
            .client
            .wait_accepted(pending.commit, sdk::WAIT)
            .await
            .unwrap();
        let welcome = owner.endpoint().welcome(pending).await.unwrap();
        member.endpoint().accept_welcome(welcome).await.unwrap();
        sdk::eventually(member.endpoint(), || async {
            member.endpoint().space_info(space).await.is_ok()
        })
        .await;
    }
    space
}

/// `owner` gives `party` the secret rights it lacks in `space`.
async fn confer(owner: &Party, party: &Party, space: SpaceId, rights: &[&str]) {
    let mut held = owner
        .endpoint()
        .authority_view(space, party.member.principal)
        .await
        .unwrap()
        .rights;
    held.extend(
        rights
            .iter()
            .map(|right| rtk_policy::Right::new(*right).unwrap()),
    );
    let sent = owner
        .endpoint()
        .publish_authority(
            space,
            party.member.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(held),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    owner.client.wait_accepted(sent, sdk::WAIT).await.unwrap();
    owner
        .endpoint()
        .publish_managed_policy(&owner.client, space)
        .await
        .unwrap();
    let rights: Vec<String> = rights.iter().map(|right| (*right).to_owned()).collect();
    eventually("the conferred rights", || async {
        for right in &rights {
            if !party
                .endpoint()
                .secret_gate_state(space, right.clone())
                .await
                .is_ok_and(|state| state.authority_allowed)
            {
                return false;
            }
        }
        true
    })
    .await;
}

/// The first controller key the test identities give `principal`.
fn controller_key(principal: PrincipalId) -> rtk_crypto::SigningKey {
    let mut rng = rtk_crypto::SeededRng::from_seed(rtk_crypto::sha256(principal.as_bytes()));
    rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller)
}

/// What a person's `rtk secret put` says of a credential for `recipients`, each with its uses.
fn credential(
    space: SpaceId,
    len: usize,
    recipients: &[(PrincipalId, u64)],
    relay_to: &[PrincipalId],
) -> Value {
    let golden: Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = json!(space);
    metadata["display_name"] = "deploy token".into();
    metadata["origin"] = "import".into();
    metadata["recipients"] = json!(recipients.iter().map(|(who, _)| who).collect::<Vec<_>>());
    metadata["value_len"] = len.into();
    metadata["declared_entropy_bits"] = 256.into();
    let policy = &mut metadata["policy"];
    policy["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
    policy["contained_uses"] = json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {
            "kind": "origin", "origin": "https://example.org", "method": "GET",
            "path_prefix": "/resource",
        },
        "rate": {"uses": 10, "per": 60_000},
    }]);
    policy["relay_to"] = json!(
        relay_to
            .iter()
            .map(|who| RelayTarget::Principal(*who))
            .collect::<Vec<_>>()
    );
    policy["max_relay_depth"] = u32::from(!relay_to.is_empty()).into();
    policy["budget"] = json!({
        "mode": "partitioned",
        "uses": recipients.iter().map(|(_, uses)| uses).sum::<u64>(),
        "slices": recipients
            .iter()
            .map(|(who, uses)| json!({"recipient": who, "size": uses}))
            .collect::<Vec<_>>(),
    });
    policy["expiry"] =
        json!(rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_days(30)));
    policy["q_l"] = 16.into();
    policy["require_charged"] = false.into();
    metadata
}

/// The person puts a secret: its refusal, or the plan its value is streamed by.
async fn put(person: &Party, metadata: Value) -> Result<SecretIngestPlan, Outcome> {
    match person
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: None,
            exchange: None,
            rotates: None,
        })
        .await
        .reply
    {
        Reply::Completed {
            result: SecretPutResult::Handoff(plan),
        } => Ok(plan),
        Reply::Reported { outcome, .. } => Err(outcome),
        reply => panic!("{reply:?}"),
    }
}

/// Send the value to the custodian's own socket, as `rtk secret put` does: no daemon sees it.
async fn stream(plan: &SecretIngestPlan, value: &[u8]) -> rtk_custodian::protocol::IngestAnswer {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = PathBuf::from(&plan.custodian_socket);
    let token = std::fs::read_to_string(socket.with_extension("token")).unwrap();
    let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let head = format!(
        "PUT /v1/imports/{} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        plan.request,
        token.trim(),
        value.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(value).await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    let body = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| &reply[at + 4..])
        .unwrap();
    serde_json::from_slice(body).unwrap()
}

/// Stream the value straight to the person's custodian, as the CLI does, and confirm the
/// activation on the person's other device: only then is anything sealed or sent.
async fn give(
    person: &Party,
    phone: &sdk::Member,
    plan: SecretIngestPlan,
    value: &[u8],
) -> SecretHandleId {
    let answer = stream(&plan, value).await;
    assert!(
        matches!(
            answer,
            rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
        ),
        "{answer:?}"
    );
    let Reply::Completed { result } = person
        .daemon
        .call::<ops::ProposalGet>(&ProposalRequest {
            proposal: plan.proposal.unwrap(),
        })
        .await
        .reply
    else {
        panic!("the activation proposal");
    };
    let proposal = result.proposal.decode().unwrap();
    let policy: rtk_secrets::policy::UsePolicy = rtk_codec::from_slice(&proposal.decision).unwrap();
    // Each recipient, and whoever the policy lets it be relayed to by name, needs the grant of
    // the person's controllers for a use that places the value in a tool (§25 D4).
    let controller = controller_key(policy.creator);
    let relayed = policy.relay.iter().flat_map(|relay| &relay.targets);
    let grants: Vec<_> = policy
        .recipients
        .iter()
        .map(|recipient| recipient.principal)
        .chain(relayed.filter_map(|target| match target {
            RelayTarget::Principal(principal) => Some(*principal),
            RelayTarget::Role { .. } => None,
        }))
        .flat_map(|recipient| policy.uses.iter().map(move |clause| (recipient, clause)))
        .map(|(recipient, clause)| {
            Signed::sign(
                ControllerGrant {
                    kind: ControllerGrantKind::PassThrough,
                    creator: policy.creator,
                    handle: policy.handle,
                    generation: policy.generation,
                    recipient,
                    destination: clause.destination.clone(),
                    use_name: clause.name.clone(),
                    expires: policy.expires,
                    acknowledgment: "acknowledged: reveal-equivalent".into(),
                },
                &controller,
            )
            .unwrap()
        })
        .collect();
    let (shown, digest) = rtkd_core::ops::secret::render_activation(&proposal, &grants).unwrap();
    for recipient in &policy.recipients {
        // The person can compare each custodian key with what its machine shows (§7.11).
        assert!(shown.contains(&data_encoding::HEXLOWER.encode(&recipient.custodian.0)));
    }
    let key = phone
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: digest,
            channel: CeremonyChannel::SeparateDevice,
            device: phone.device,
            confirmed_at: person.endpoint().now(),
        },
        &key,
    )
    .unwrap();
    let confirmed = person
        .daemon
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: grants
                .iter()
                .map(|grant| Rce::new(grant).unwrap())
                .collect(),
            proposal: proposal.id,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
        })
        .await
        .reply;
    assert!(
        matches!(confirmed, Reply::Completed { .. }),
        "{confirmed:?}"
    );
    policy.handle
}

/// The one `secret` message `party` sees in `space`.
async fn sent_secret(party: &Party, space: SpaceId) -> MessageRef {
    let mut found = Vec::new();
    for entry in party.endpoint().history(space).await.unwrap() {
        if let Ok(visible) = party.endpoint().visible_message(entry.message).await
            && matches!(visible.payload, Payload::Secret(_))
        {
            found.push(visible.message);
        }
    }
    let [message] = found[..] else {
        panic!("one secret message, not {}", found.len());
    };
    message
}

async fn burn(party: &Party, message: MessageRef) {
    let request = party.endpoint().request_burn(message).await.unwrap();
    party.client.burn(request).await.unwrap();
}

/// SEC-7.11-S2-RECIPIENT-GATE: a person's credential goes to nobody outside the space, to no agent
/// whose custodian its own user can read, and to none whose custodian only claims to run on
/// another machine; and that agent's daemon puts nothing into such a custodian's custody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_goes_to_no_recipient_whose_custody_does_not_allow_it() {
    // What is built behind the gate that this version keeps closed.
    rtkd_core::secret_sharing::open();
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
    let (_custodian, unplaced) = separate_custodian(apart.path()).await;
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
            "a custodian not known to run on another machine",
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
        .err()
        .expect("no use is prepared there");
    assert_eq!(refused.outcome(), Outcome::UnsupportedForRecipient);
    assert!(refused.to_string().contains("another machine"), "{refused}");
    for party in [person, remote, shared] {
        party.stop().await;
    }
    supervisor.shutdown().await.unwrap();
}

/// SEC-7.11-IMPORT-FROM-DEVICE, SEC-7.11-RELAY, SEC-7.11-S2-RECIPIENT-GATE: a person gives two
/// agents a credential none of their machines sees; each has exactly its slice, also when recording
/// it is cut off; one relays part of its own to a third, once; a copy posted by somebody else
/// changes nothing; the creator's burn and revocation reach every share, and so does leaving the
/// space; and the value is in nothing an endpoint or the broker stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_gives_agents_a_credential_that_one_of_them_relays() {
    // What is built behind the gate that this version keeps closed.
    rtkd_core::secret_sharing::open();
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
    let (b_custodian, b_peer) = separate_custodian(homes[1].path()).await;
    let (c_custodian, c_peer) = separate_custodian(homes[2].path()).await;
    let (d_custodian, d_peer) = separate_custodian(homes[3].path()).await;
    let apart = |remote: RemoteCustodian| CustodianPeer::Remote(Arc::new(remote.assume_apart()));
    let mut person = Party::start(&world, human, Some(CustodianPeer::Local(role))).await;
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
    for party in [&b, &c, &d] {
        // The person's other device, whose declaration says agents cannot reach it.
        party
            .endpoint()
            .record_posture(phone.endpoint.posture(phone.device).await.unwrap().unwrap())
            .await
            .unwrap();
    }
    confer(&person, &person, space, &["secret:create", "secret:share"]).await;
    confer(&person, &b, space, &["secret:use", "secret:share"]).await;
    confer(&person, &c, space, &["secret:use"]).await;
    let who = |party: &Party| party.member.principal;

    let canary = Canary::generate(&mut OsRng);
    let value = canary.value().to_vec();
    let given = async |recipients: &[(PrincipalId, u64)], relay_to: &[PrincipalId]| {
        let metadata = credential(space, value.len(), recipients, relay_to);
        let plan = put(&person, metadata).await.unwrap();
        give(&person, &phone, plan, &value).await
    };

    // ---- Two recipients, each with its own slice; one may relay (§7.11 "Budgets") ----
    // The first try of each to record what its custodian just took fails, as a full disk or a
    // crash would make it.
    const RECORD: &str = "secret.received.accepted";
    rtk_env::failpoints::set(RECORD, rtk_env::failpoints::Action::Error);
    let handle = given(&[(who(&b), 10), (who(&c), 5)], &[who(&d)]).await;
    eventually("both agents' custody", || async {
        b.remaining(handle).await == Some(10) && c.remaining(handle).await == Some(5)
    })
    .await;
    assert_eq!(
        b.relay(handle, who(&d), 1, 1).await,
        Err(Outcome::NotFound),
        "not usable before it is recorded"
    );
    rtk_env::failpoints::remove(RECORD);
    // A principal the policy does not name. The refusal shows that the secret is recorded.
    eventually("the cut-off acceptance to be finished", || async {
        b.relay(handle, who(&c), 1, 1).await == Err(Outcome::PolicyDenied)
    })
    .await;
    assert_eq!(
        person.remaining(handle).await,
        None,
        "the person keeps no use of it"
    );

    // ---- A copy somebody else posts, and burns, changes nothing for whoever holds it ----
    let first = sent_secret(&c, space).await;
    let copy = c
        .endpoint()
        .send(Compose::new(
            space,
            c.endpoint().space_info(space).await.unwrap().main_thread,
            Payload::Secret(c.endpoint().sealed_secret(first).await.unwrap()),
        ))
        .await
        .unwrap();
    c.client.wait_accepted(copy, sdk::WAIT).await.unwrap();
    let copy = c.endpoint().sent_ref(copy).await.unwrap();
    eventually("the copy to be judged", || async {
        b.endpoint().visible_message(copy).await.is_ok()
            && b.endpoint().received_secrets().await.unwrap().is_empty()
    })
    .await;
    burn(&c, copy).await;
    eventually("the copy's burn", || async {
        b.endpoint().secret_burned(copy).await.unwrap()
    })
    .await;

    // ---- A relay moves uses, once, and only where the policy and the recipient allow ----
    assert_eq!(
        c.relay(handle, who(&d), 1, 2).await,
        Err(Outcome::PolicyDenied),
        "a relayer without secret:share"
    );
    assert_eq!(
        b.relay(handle, who(&d), 11, 3).await,
        Err(Outcome::SecretBudgetExhausted),
        "more than the relayer's slice"
    );
    assert_eq!(b.remaining(handle).await, Some(10));
    // Its token stands: the custodian pinned the issuer that the cut-off acceptance kept.
    assert_eq!(b.relay(handle, who(&d), 4, 4).await, Ok(4));
    // Before and after the first share arrived, a second would be lost at its custodian.
    assert_eq!(
        b.relay(handle, who(&d), 2, 5).await,
        Err(Outcome::PolicyDenied)
    );
    eventually("the relayed share", || async {
        d.remaining(handle).await == Some(4)
    })
    .await;
    assert_eq!(
        b.relay(handle, who(&d), 2, 6).await,
        Err(Outcome::PolicyDenied)
    );
    assert_eq!(b.remaining(handle).await, Some(6), "moved once, not copied");
    let relayed = b_custodian.ledger(handle, 0).await.unwrap();
    assert!(relayed.iter().any(|entry| matches!(
        entry.statement.event,
        LedgerEvent::Relay { transferred: 4, .. }
    )));

    // ---- The creator's burn and revocation reach every share (§7.11 "Revoke and burn") ----
    for custodian in [&b_custodian, &c_custodian] {
        let held = custodian.explain(handle).await.unwrap();
        assert!(!held.burned && !held.revoked, "the copy's burn ended it");
    }
    // The broker takes a revocation from any member of the space; the holders do not count one
    // that is not the creator's.
    c.client.revoke_secret(space, handle).await.unwrap();
    eventually("the rival's revocation in everyone's feed", || async {
        b.client.refresh_authority().await.is_ok() && d.client.refresh_authority().await.is_ok()
    })
    .await;
    assert_eq!(
        b.relay(handle, who(&d), 7, 7).await,
        Err(Outcome::SecretBudgetExhausted),
        "it stands, and lacks only the uses"
    );
    burn(&person, first).await;
    for (name, custodian) in [
        ("b", &b_custodian),
        ("c", &c_custodian),
        ("d", &d_custodian),
    ] {
        eventually(&format!("the creator's burn at {name}"), || async {
            let held = custodian.explain(handle).await.unwrap();
            held.burned || held.revoked
        })
        .await;
    }
    let revoked = given(&[(who(&c), 3)], &[]).await;
    let left = given(&[(who(&c), 3)], &[]).await;
    eventually("the next two secrets", || async {
        c.remaining(revoked).await == Some(3) && c.remaining(left).await == Some(3)
    })
    .await;
    let reply = person
        .daemon
        .call::<ops::SecretRevoke>(&SecretRequest { handle: revoked })
        .await
        .reply;
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    let ended = async |handle| c_custodian.explain(handle).await.unwrap().revoked;
    eventually("the revocation", || ended(revoked)).await;
    assert!(!ended(left).await, "another secret stands");

    // ---- The recipient's own rule decides, and nothing moves without it (§12.9) ----
    sdk::refuse_secrets(&world.pki, &c.member).await;
    assert_eq!(
        put(
            &person,
            credential(space, value.len(), &[(who(&c), 1)], &[])
        )
        .await
        .err(),
        Some(Outcome::DeclinedByRecipientPolicy)
    );

    // ---- Outside the space no revocation would arrive, so leaving it ends the secret ----
    let removal = person
        .endpoint()
        .remove_device(space, c.member.device)
        .await
        .unwrap();
    person
        .client
        .wait_accepted(removal, sdk::WAIT)
        .await
        .unwrap();
    eventually("the end of what it held there", || ended(left)).await;

    // ---- Whoever leaves is told what ends with them ----
    // `left` still stands as far as its creator's device knows.
    let leaving = person
        .daemon
        .call::<ops::SpaceLeave>(&SpaceRequest { space })
        .await
        .reply;
    assert!(
        matches!(
            &leaving,
            Reply::Reported {
                outcome: Outcome::LeavePending,
                reason: Some(reason),
                ..
            } if reason.contains("1 secrets you shared")
        ),
        "{leaving:?}"
    );

    // ---- The value is in nothing an endpoint, the person's daemon or the broker stored ----
    let scanner = CanaryScanner::new([canary]).unwrap();
    let databases = [&person, &b, &c, &d].map(|party| party.member.dir.path().to_owned());
    let states = [&person, &b, &c, &d].map(|party| party.state.path().to_owned());
    for root in databases
        .iter()
        .chain(&states)
        .chain([&world.dir.path().to_owned(), &homes[0].path().to_owned()])
        .chain(
            &homes[1..]
                .iter()
                .map(|home| home.path().to_owned())
                .collect::<Vec<_>>(),
        )
    {
        let leaks = scanner.scan_dir(root).unwrap();
        assert!(leaks.is_empty(), "the value is in {root:?}: {leaks:?}");
    }
    for party in [person, b, c, d] {
        party.stop().await;
    }
    supervisor.shutdown().await.unwrap();
}
