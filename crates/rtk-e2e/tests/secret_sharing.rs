//! Secrets given to somebody else (PRD §7.11 "Import from another device", "Relaying a secret",
//! §12.9, §4.7), through the members' daemons, a broker and real custodians: a person's daemon
//! with the custodian process it supervises, and agents whose custodians run apart from them at
//! SC-1 behind mutually authenticated TLS. A person's second device confirms what leaves. The
//! value is planted as a canary and looked for in everything the endpoints and the broker store.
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
use rtk_crypto::{KeyStore, OsRng};
use rtk_custodian::remote::serve_remote;
use rtk_custodian::{
    CellBackend, ConformanceInput, Custodian, CustodianConfig, LedgerEvent, StoreConfig,
};
use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, KeyCustody, PrincipalKind,
    RelayTarget, Signed,
};
use rtk_sdk::{BrokerClient, JoinDecision, SpaceKind};
use rtk_secrets::custody::Conformance;
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind};
use rtk_testkit::{
    TestCa,
    canary::{Canary, CanaryScanner},
};
use rtk_types::{
    CustodianClass, DurationMs, Outcome, PrincipalId, RequestId, SecretHandleId, SpaceId,
};
use rtkd_core::{
    custody::{CustodianPeer, RemoteCustodian},
    supervisor::{ProcessRole, RestartPolicy, Supervisor, SupervisorPlan},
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

/// A custodian on "another machine", and the peer a daemon reaches it through.
async fn separate_custodian(directory: &std::path::Path) -> (Custodian, CustodianPeer) {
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
    (custodian, CustodianPeer::Remote(Arc::new(remote)))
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
            reply => panic!("{reply:?}"),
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

/// SEC-7.11-IMPORT-FROM-DEVICE, SEC-7.11-RELAY, SEC-7.11-S2-RECIPIENT-GATE: a person gives two
/// agents a credential none of their machines sees; each has exactly its slice; one relays part of its
/// own to a third; whoever may not have it is refused before anything is sealed; a revocation
/// reaches every custodian; and the key is in nothing an endpoint or the broker stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_gives_agents_a_credential_that_one_of_them_relays() {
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
    let mut person = Party::start(&world, human, Some(CustodianPeer::Local(role))).await;
    let mut b = Party::start(&world, agent(9103).await, Some(b_peer)).await;
    let mut c = Party::start(&world, agent(9104).await, Some(c_peer)).await;
    let mut d = Party::start(&world, agent(9105).await, Some(d_peer)).await;
    // An agent whose custodian runs as its own user, and one whose daemon has none.
    let mut bare = Party::start(&world, agent(9106).await, None).await;
    let shared = rtk_crypto::X25519Secret::generate(&mut OsRng).public_key();
    bare.endpoint()
        .certify_custodian(
            shared,
            bare.endpoint().device_key(),
            CustodianClass::Sc3,
            [3; 32],
        )
        .await
        .unwrap();
    for (left, right) in [
        (&person, &b),
        (&person, &c),
        (&person, &d),
        (&person, &bare),
        (&b, &c),
        (&b, &d),
        (&b, &bare),
        (&c, &d),
        (&c, &bare),
        (&d, &bare),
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
    let space = team(&world, &person, &[&b, &c, &d, &bare]).await;
    publish(
        &world,
        &mut [&mut person, &mut b, &mut c, &mut d, &mut bare],
    )
    .await;
    for party in [&b, &c, &d, &bare] {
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

    // ---- Who may not have it is refused before anything is sealed (§7.11, §12.9) ----
    let canary = Canary::generate(&mut OsRng);
    let value = canary.value().to_vec();
    let ask = async |to: PrincipalId| {
        put(&person, credential(space, value.len(), &[(to, 1)], &[]))
            .await
            .err()
    };
    assert_eq!(
        ask(PrincipalId::from_bytes([99; 16])).await,
        Some(Outcome::NotAdmitted),
        "a principal outside the space"
    );
    assert_eq!(
        ask(who(&bare)).await,
        Some(Outcome::UnsupportedForRecipient),
        "a custodian its agent can read"
    );
    assert!(
        !person.state.path().join("secret-policies").exists(),
        "a refused put leaves nothing behind"
    );

    // ---- Two recipients, each with its own slice; one may relay (§7.11 "Budgets") ----
    let plan = put(
        &person,
        credential(
            space,
            value.len(),
            &[(who(&b), 10), (who(&c), 5)],
            &[who(&d)],
        ),
    )
    .await
    .unwrap();
    let handle = give(&person, &phone, plan, &value).await;
    eventually("both agents' custody", || async {
        b.remaining(handle).await == Some(10) && c.remaining(handle).await == Some(5)
    })
    .await;
    assert_eq!(
        person.remaining(handle).await,
        None,
        "the person keeps no use of it"
    );

    // ---- A relay moves uses, once, and only where the policy and the recipient allow ----
    assert_eq!(
        b.relay(handle, who(&c), 1, 1).await,
        Err(Outcome::PolicyDenied),
        "a principal the policy does not name"
    );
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
    assert_eq!(b.relay(handle, who(&d), 4, 4).await, Ok(4));
    eventually("the relayed share", || async {
        d.remaining(handle).await == Some(4)
    })
    .await;
    assert_eq!(b.remaining(handle).await, Some(6), "moved, not copied");
    assert!(
        b.relay(handle, who(&d), 2, 5).await.is_err(),
        "a second share would be lost at a custodian that holds one"
    );
    assert_eq!(b.remaining(handle).await, Some(6));
    let relayed = b_custodian.ledger(handle, 0).await.unwrap();
    assert!(relayed.iter().any(|entry| matches!(
        entry.statement.event,
        LedgerEvent::Relay { transferred: 4, .. }
    )));

    // ---- The recipient's own rule decides, and nothing moves without it (§12.9) ----
    c.endpoint()
        .configure_consent(
            Some(rtk_proto::ConsentManifest {
                principal: who(&c),
                version: 1,
                base_version: None,
                issued_at: c.endpoint().now(),
                rules: vec![
                    rtk_proto::ConsentRule::new(
                        rtk_proto::ConsentSubject::Anyone,
                        rtk_proto::ConsentAction::Secrets,
                        rtk_proto::ConsentDecision::Deny,
                        None,
                        rtk_proto::ConsentScope::Global,
                        None,
                        false,
                        None,
                        None,
                    )
                    .unwrap(),
                ],
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(ask(who(&c)).await, Some(Outcome::DeclinedByRecipientPolicy));

    // ---- Revocation reaches every custodian that holds a share (§7.11 "Revoke and burn") ----
    let revoked = person
        .daemon
        .call::<ops::SecretRevoke>(&SecretRequest { handle })
        .await
        .reply;
    assert!(matches!(revoked, Reply::Completed { .. }), "{revoked:?}");
    for (name, custodian) in [
        ("b", &b_custodian),
        ("c", &c_custodian),
        ("d", &d_custodian),
    ] {
        eventually(&format!("the revocation at {name}"), || async {
            custodian.explain(handle).await.unwrap().revoked
        })
        .await;
    }

    // ---- The value is in nothing an endpoint, the person's daemon or the broker stored ----
    let scanner = CanaryScanner::new([canary]).unwrap();
    let databases = [&person, &b, &c, &d, &bare].map(|party| party.member.dir.path().to_owned());
    let states = [&person, &b, &c, &d, &bare].map(|party| party.state.path().to_owned());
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
    for party in [person, b, c, d, bare] {
        party.stop().await;
    }
    supervisor.shutdown().await.unwrap();
}
