//! People and agents with their own daemons and custodians in one space, for the tests of what
//! becomes of a secret on more than one device (PRD §7.11).
#![allow(dead_code)]
use crate::member_daemon::Daemon;
use crate::{deployment, sdk};
use rtk_api::{dto::*, ops};
use rtk_crypto::{KeyStore, OsRng};
use rtk_custodian::remote::serve_remote;
use rtk_custodian::{CellBackend, ConformanceInput, Custodian, CustodianConfig, StoreConfig};
use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Payload, RelayTarget, Signed,
};
use rtk_sdk::BrokerClient;
use rtk_secrets::custody::Conformance;
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind};
use rtk_testkit::TestCa;
use rtk_types::{
    CustodianClass, DurationMs, MessageRef, Outcome, PrincipalId, RequestId, SecretHandleId,
    SpaceId,
};
use rtkd_core::custody::{CustodianPeer, RemoteCustodian};
use serde_json::{Value, json};
use std::{num::NonZeroUsize, path::PathBuf, sync::Arc, time::Duration};

/// How long a daemon's own rounds may take to act.
pub const PATIENCE: Duration = Duration::from_secs(60);

pub async fn eventually<F, Fut>(what: &str, mut holds: F)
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

/// The custodian in `directory`, whose statement earned SC-1 for the build `build`.
async fn opened(
    directory: &std::path::Path,
    build: [u8; 32],
    network: Option<rtk_custodian::NetworkConfig>,
) -> Custodian {
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let (file, unlock) = (
        directory.join("keys.rce"),
        rtk_crypto::Unlock::MachineKey(&key),
    );
    let keys = if file.exists() {
        rtk_crypto::FileKeyStore::open(&file, unlock, &machine)
    } else {
        rtk_crypto::FileKeyStore::create(&file, unlock, Default::default(), &machine)
    }
    .unwrap();
    let clock = network.as_ref().map_or_else(
        || Arc::new(rtk_env::SystemClock) as Arc<dyn rtk_env::Clock>,
        |net| net.clock.clone(),
    );
    let custodian = Custodian::open(CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: Arc::new(keys),
        clock: clock.clone(),
        network,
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
            build_digest: build,
            constructions: vec![rtkd_core::custody::REMOTE.into()],
        },
        cells: CellBackend::Unavailable,
        rng: Box::new(OsRng),
        bounds: Default::default(),
        designations: Default::default(),
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap();
    // As if somebody had verified whose keys its daemon names.
    custodian.vouch_for_recipients();
    custodian
}

/// What serves a custodian, so that it can be ended and begun again.
pub struct Serving {
    directory: PathBuf,
    ca: TestCa,
    server: rtk_testkit::ServerCert,
    client: rtk_testkit::ServerCert,
    port: u16,
    elsewhere: bool,
    running: Option<(
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<rtk_custodian::Result<()>>,
    )>,
}
impl Serving {
    pub async fn stop(&mut self) {
        let (stop, task) = self.running.take().unwrap();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
    /// Serve `custodian` until the test's runtime ends, or the next build is installed.
    async fn serve(&mut self, custodian: Custodian) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", self.port))
            .await
            .unwrap();
        self.port = listener.local_addr().unwrap().port();
        let elsewhere = self.elsewhere;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve_remote(
            custodian,
            listener,
            TlsIdentity::from_pkcs8(
                self.server.chain(),
                zeroize::Zeroizing::new(self.server.key_der().secret_der().to_vec()),
            )
            .unwrap(),
            TrustRoots::Private(vec![self.ca.cert_der()]),
            vec![SpkiPin::from_certificate(&self.client.chain()[0]).unwrap()],
            // This process stands in for the other machine; `remote_custodian` runs a real one.
            move |name| {
                if elsewhere {
                    rtk_identity::HostMark::new(name, Some(b"another"), Some(b"another"))
                } else {
                    rtkd_core::second_device::host_mark(name)
                }
            },
            // A test that keeps nothing of this lets it serve on.
            async {
                if stopped.await.is_err() {
                    std::future::pending::<()>().await;
                }
            },
        ));
        self.running = Some((stop, task));
    }
    /// The same custodian started again with the next build of its program, which states another
    /// statement. `before` is the test's own hold on it: one process at a time has its keys.
    pub async fn update(&mut self, before: Custodian) -> Custodian {
        self.stop().await;
        drop(before);
        let custodian = opened(&self.directory, [8; 32], None).await;
        self.serve(custodian.clone()).await;
        custodian
    }
}

/// Have the custodian with its state in `home` verify the feed of this deployment's broker.
pub fn follow_broker(world: &deployment::Deployment, home: &std::path::Path) {
    let broker = rtkd_core::endpoint::RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://127.0.0.1:{}/v1/ws", world.port),
        ca: world.ca.cert_der().to_vec(),
        broker: world.pki.broker.verifying_key(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        anchor: rtk_sdk::local_broker::TrustAnchor {
            org: world.pki.org,
            root: world.pki.root.verifying_key(),
            authorities: vec![world.pki.authority_cert.clone()],
            namespace: None,
            probationary: false,
            generation: 0,
            signers: None,
        },
        behind_proxy: false,
    };
    std::fs::write(
        home.join("remote-broker.rce"),
        rtk_codec::to_vec(&broker).unwrap(),
    )
    .unwrap();
}

/// A custodian behind mutually authenticated TLS whose statement earned SC-1, and how a daemon
/// reaches it: `elsewhere`, or on the daemon's own machine.
pub async fn separate_custodian(
    directory: &std::path::Path,
    elsewhere: bool,
) -> (Custodian, RemoteCustodian) {
    let (custodian, remote, _) = served_custodian(directory, elsewhere).await;
    (custodian, remote)
}
/// As [`separate_custodian`], with what serves it.
pub async fn served_custodian(
    directory: &std::path::Path,
    elsewhere: bool,
) -> (Custodian, RemoteCustodian, Serving) {
    networked_custodian(directory, elsewhere, None).await
}

pub async fn networked_custodian(
    directory: &std::path::Path,
    elsewhere: bool,
    network: Option<rtk_custodian::NetworkConfig>,
) -> (Custodian, RemoteCustodian, Serving) {
    let custodian = opened(directory, [7; 32], network).await;
    let ca = TestCa::new();
    let mut serving = Serving {
        directory: directory.to_owned(),
        server: ca.issue_localhost(),
        client: ca.issue_client("rtkd.test"),
        ca,
        port: 0,
        elsewhere,
        running: None,
    };
    serving.serve(custodian.clone()).await;
    let Serving {
        ca,
        server,
        client,
        port,
        ..
    } = &serving;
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
        bridge: false,
        ownership: Some(
            rtk_custodian::Ownership::sign(
                rtk_custodian::Placement::at(
                    SpkiPin::from_certificate(&client.chain()[0]).unwrap().0,
                    identity.statement_key,
                    |id| rtk_identity::HostMark::new(id, Some(b"another"), None),
                )
                .unwrap(),
                ["fixture-a".into(), "fixture-b".into()],
                &rtk_crypto::SigningKey::generate(
                    &mut rtk_crypto::OsRng,
                    rtk_crypto::KeyClass::OrgRoot,
                ),
            )
            .unwrap()
            .encode()
            .unwrap(),
        ),
        client_certificate: file("client.der", client.chain()[0].as_ref()),
        client_key: file("client.key", client.key_der().secret_der()),
    };
    let remote = RemoteCustodian::connect(&config).await.unwrap();
    (custodian, remote, serving)
}

/// A backup of the custodian in `directory` as it is now: its database and its keys, for
/// [`separate_custodian`] to start from.
pub fn backup(directory: &std::path::Path) -> tempfile::TempDir {
    let copy = rtk_testkit::private_tempdir().unwrap();
    let database = rusqlite::Connection::open(directory.join("custodian.db")).unwrap();
    let to = copy.path().join("custodian.db");
    database
        .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
        .unwrap();
    for entry in std::fs::read_dir(directory).unwrap() {
        let name = entry.unwrap().file_name();
        if name.to_str().unwrap().starts_with("keys.rce") || name == "machine.key" {
            std::fs::copy(directory.join(&name), copy.path().join(&name)).unwrap();
        }
    }
    copy
}

/// A member with its daemon, whose reception of secrets runs as `rtkd run` runs it.
pub struct Party {
    pub member: sdk::Member,
    pub client: Arc<BrokerClient>,
    pub daemon: Daemon,
    pub state: tempfile::TempDir,
    pub reception: tokio::task::JoinHandle<()>,
    pub entry: Option<rtk_kt::KtEntry>,
}
impl Party {
    pub async fn start(
        world: &deployment::Deployment,
        member: sdk::Member,
        peer: Option<CustodianPeer>,
    ) -> Self {
        Self::resume(world, member, rtk_testkit::private_tempdir().unwrap(), peer).await
    }
    /// The same device, on again after [`Self::stop`].
    pub async fn resume(
        world: &deployment::Deployment,
        member: sdk::Member,
        state: tempfile::TempDir,
        peer: Option<CustodianPeer>,
    ) -> Self {
        let client = world.client(&member).await;
        Self::connected(&world.pki, member, client, state, peer).await
    }
    pub async fn connected(
        pki: &sdk::Pki,
        member: sdk::Member,
        client: Arc<BrokerClient>,
        state: tempfile::TempDir,
        peer: Option<CustodianPeer>,
    ) -> Self {
        Self::keyed(pki, member, client, state, peer, None).await
    }
    /// The same, with the key store that the daemon signs what it takes in from outside with.
    pub async fn keyed(
        pki: &sdk::Pki,
        member: sdk::Member,
        client: Arc<BrokerClient>,
        state: tempfile::TempDir,
        peer: Option<CustodianPeer>,
        keys: Option<Arc<rtk_crypto::FileKeyStore>>,
    ) -> Self {
        client.flush();
        let daemon = Daemon::start_under(
            pki,
            &member,
            client.clone(),
            state.path().to_owned(),
            false,
            peer,
            keys,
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
    pub fn endpoint(&self) -> &rtk_sdk::Endpoint {
        &self.member.endpoint
    }
    /// Turn the device off. What it holds stays.
    pub async fn stop(self) -> (sdk::Member, tempfile::TempDir) {
        self.daemon.context.lifecycle.shutdown.cancel();
        self.reception.await.unwrap();
        self.daemon.close().await;
        // A test that cut the device off stopped it already.
        let _ = self.client.stop().await;
        (self.member, self.state)
    }
    /// The uses the handle shows in this party's own custody, or nothing where it holds none.
    pub async fn remaining(&self, handle: SecretHandleId) -> Option<u64> {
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
    pub async fn relay(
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

/// Each device journals what it signed about its custodian, as its daemon does, and each reads it of
/// the others.
pub async fn stated(parties: &[&Party]) {
    for party in parties {
        let endpoint = party.endpoint();
        endpoint.state_custodian(&party.client).await.unwrap();
    }
    for party in parties {
        let endpoint = party.endpoint();
        endpoint.sync_identity(&party.client).await.unwrap();
        endpoint
            .sync_member_identities(&party.client)
            .await
            .unwrap();
    }
}

/// Publish what each party's device certified, as its identity authority would, and let every
/// other party prove it.
pub async fn publish(world: &deployment::Deployment, parties: &mut [&mut Party]) {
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
        // A maintenance round of its daemon reads the entry back before SC-1 is in force.
        if let Some(CustodianPeer::Remote(remote)) = &party.daemon.context.custodian {
            remote.assume_published();
        }
        let facts = party.member.facts.clone();
        for other in parties.iter() {
            other
                .endpoint()
                .record_principal(facts.clone())
                .await
                .unwrap();
        }
    }
    let parties: Vec<&Party> = parties.iter().map(|party| &**party).collect();
    stated(&parties).await;
}

/// A team space of `owner` with every one of `members` in it.
pub async fn team(world: &deployment::Deployment, owner: &Party, members: &[&Party]) -> SpaceId {
    let members: Vec<(&sdk::Member, &BrokerClient)> = members
        .iter()
        .map(|party| (&party.member, &*party.client))
        .collect();
    world.team((&owner.member, &owner.client), &members).await
}

/// `owner` gives `party` the secret rights it lacks in `space`.
pub async fn confer(owner: &Party, party: &Party, space: SpaceId, rights: &[&str]) {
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
pub fn controller_key(principal: PrincipalId) -> rtk_crypto::SigningKey {
    sdk::controller_key(principal)
}

/// What a person's `rtk secret put` says of a credential for `recipients`, each with its uses.
pub fn credential(
    space: SpaceId,
    len: usize,
    recipients: &[(PrincipalId, u64)],
    relay_to: &[PrincipalId],
) -> Value {
    let golden: Value = serde_json::from_slice(include_bytes!(
        "../../../rtk-api/tests/golden/requests.json"
    ))
    .unwrap();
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

/// The length of the values the tests plant ([`rtk_testkit::canary::Canary::generate`]).
pub const VALUE_LEN: usize = 64;

/// The person puts a secret: its refusal, or the plan its value is streamed by.
pub async fn put(person: &Party, metadata: Value) -> Result<SecretIngestPlan, Outcome> {
    replace(person, metadata, None).await
}
/// As [`put`], for the next generation of `rotates`.
pub async fn replace(
    person: &Party,
    metadata: Value,
    rotates: Option<SecretHandleId>,
) -> Result<SecretIngestPlan, Outcome> {
    match person
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: None,
            exchange: None,
            rotates,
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
pub async fn stream(
    plan: &SecretIngestPlan,
    value: &[u8],
) -> rtk_custodian::protocol::IngestAnswer {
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
pub async fn give(
    person: &Party,
    phone: &sdk::Member,
    plan: SecretIngestPlan,
    value: &[u8],
) -> SecretHandleId {
    staged(&plan, value).await;
    let (handle, confirmed) = confirm(person, phone, plan.proposal.unwrap()).await;
    assert!(
        matches!(confirmed, Reply::Completed { .. }),
        "{confirmed:?}"
    );
    handle
}

/// Stream the value to the person's custodian, where it waits for its activation.
pub async fn staged(plan: &SecretIngestPlan, value: &[u8]) {
    let answer = stream(plan, value).await;
    assert!(
        matches!(
            answer,
            rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
        ),
        "{answer:?}"
    );
}

/// Confirm the activation `proposal` on the person's other device.
pub async fn confirm(
    person: &Party,
    phone: &sdk::Member,
    proposal: rtk_types::ProposalId,
) -> (SecretHandleId, Reply<Committed>) {
    let controller = controller_key(person.member.principal);
    confirm_with(person, phone, proposal, &[controller]).await
}
/// As [`confirm`], with these of the person's controllers at hand. The first grants the uses.
pub async fn confirm_with(
    person: &Party,
    phone: &sdk::Member,
    proposal: rtk_types::ProposalId,
    controllers: &[rtk_crypto::SigningKey],
) -> (SecretHandleId, Reply<Committed>) {
    let Reply::Completed { result } = person
        .daemon
        .call::<ops::ProposalGet>(&ProposalRequest { proposal })
        .await
        .reply
    else {
        panic!("the activation proposal");
    };
    let proposal = result.proposal.decode().unwrap();
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    // Each recipient, and whoever the policy lets it be relayed to by name, needs the grant of
    // the person's controllers for a use that places the value in a tool (§25 D4).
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
            rtk_secrets::policy::SignedGrant::sign(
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
                &controllers[0],
            )
            .unwrap()
        })
        .chain(ControllerGrant::top_up(&policy).iter().flat_map(|top_up| {
            controllers.iter().map(|controller| {
                rtk_secrets::policy::SignedGrant::sign(top_up.clone(), controller).unwrap()
            })
        }))
        .collect();
    let (shown, digest) = rtkd_core::ops::secret::render_activation(&proposal, &grants).unwrap();
    if let Some(relay) = &policy.relay {
        assert!(!shown.contains("1 hops"));
        assert!(!shown.contains("Principal("));
        for target in &relay.targets {
            if let RelayTarget::Principal(id) = target {
                assert!(shown.contains(&id.to_string()));
            }
        }
    }
    for recipient in &policy.recipients {
        let device = recipient.device.expect("the signed device ID");
        assert!(shown.contains(&format!("device {device}")));
        // The person can compare each custodian key with what its machine shows (§7.11).
        assert!(shown.contains(&data_encoding::HEXLOWER.encode(&recipient.custodian.0)));
    }
    let grants = grants
        .iter()
        .map(|grant| Rce::new(grant).unwrap())
        .collect();
    let confirmed = agreed(person, phone, &proposal, digest, grants).await;
    (policy.handle, confirmed)
}

/// The person's yes to `proposal`, from their other device, as `person`'s daemon takes it.
async fn agreed(
    person: &Party,
    phone: &sdk::Member,
    proposal: &rtk_proto::Proposal,
    rendered: rtk_proto::RenderedDigest,
    secret_grants: Vec<Rce<rtk_secrets::policy::SignedGrant>>,
) -> Reply<Committed> {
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
            rendered,
            channel: CeremonyChannel::SeparateDevice,
            device: phone.device,
            confirmed_at: person.endpoint().now(),
        },
        &key,
    )
    .unwrap();
    person
        .daemon
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants,
            proposal: proposal.id,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
        })
        .await
        .reply
}

/// The person approves what `question` asks, on their other device.
pub async fn approve(person: &Party, phone: &sdk::Member, question: MessageRef) {
    let proposed = person
        .daemon
        .call::<ops::ApprovalPropose>(&MessageRequest { message: question })
        .await
        .reply;
    let Reply::Completed { result } = proposed else {
        panic!("{proposed:?}");
    };
    let proposal = result.proposal.decode().unwrap();
    let rendered = person.endpoint().proposal(proposal.id).await.unwrap();
    let answer = agreed(person, phone, &proposal, rendered.digest, Vec::new()).await;
    assert!(
        !matches!(
            answer.outcome(),
            Some(Outcome::PolicyDenied | Outcome::CeremonyRequired)
        ),
        "{answer:?}"
    );
}

/// The one `secret` message `party` sees in `space`.
pub async fn sent_secret(party: &Party, space: SpaceId) -> MessageRef {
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

/// The message that gave the newest generation of the secret `handle`, as `party` reads the space.
pub async fn message_of(party: &Party, space: SpaceId, handle: SecretHandleId) -> MessageRef {
    let mut newest = None;
    for entry in party.endpoint().history(space).await.unwrap() {
        if let Ok(payload) = party.endpoint().sealed_secret(entry.message).await
            && payload.handle.id() == handle
        {
            newest = Some(entry.message);
        }
    }
    newest.expect("a message with this secret")
}

pub async fn burn(party: &Party, message: MessageRef) {
    let request = party.endpoint().request_burn(message).await.unwrap();
    party.client.burn(request).await.unwrap();
}

/// `rtk burn` by `party`'s daemon.
pub async fn burn_by_daemon(party: &Party, message: MessageRef) {
    let reply = party
        .daemon
        .call::<ops::Burn>(&BurnRequest {
            message,
            preserve_for_report: Some(false),
        })
        .await
        .reply;
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    assert!(
        serde_json::to_string(&reply)
            .unwrap()
            .contains("rotate the credential at its source")
    );
}

/// `rtk secret revoke` by `party`'s daemon.
pub async fn revoke(party: &Party, handle: SecretHandleId) -> Reply<SecretRevoked> {
    party
        .daemon
        .call::<ops::SecretRevoke>(&SecretRequest { handle })
        .await
        .reply
}

struct Local;
impl rtk_net::Dns for Local {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>> + Send + 'a>,
    > {
        Box::pin(async { Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()]) })
    }
}

/// The one endpoint that may receive the credential `value`, for one request to cancel a run. No
/// public network.
pub async fn destination(
    value: &rtk_testkit::canary::Canary,
) -> (
    rtk_custodian::NetworkConfig,
    rtkd_core::custody::NetworkProvision,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ca = rtk_testkit::TestCa::new();
    let cert = ca.issue_localhost();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("https://{addr}");
    let mut policy = rtk_net::NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((rtk_net::Protocol::Https, addr.port()));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: rtk_net::Origin::parse(&origin).unwrap(),
            addresses: [addr.ip()].into(),
        });
    let provision = rtkd_core::custody::NetworkProvision {
        ca: ca.cert_der().to_vec(),
        postgres: None,
        bounds: Default::default(),
        ports: Vec::new(),
        destinations: vec![rtkd_core::custody::PinnedDestination {
            origin,
            addresses: vec![addr.ip()],
            spki: rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
                .unwrap()
                .0,
        }],
    };
    let network = rtk_custodian::NetworkConfig {
        policy,
        dns: Arc::new(Local),
        roots: rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
        clock: Arc::new(rtk_env::SystemClock),
    };
    let expected = zeroize::Zeroizing::new(value.value().to_vec());
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()));
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = tls.accept(tcp).await.unwrap();
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 16384);
            bytes.push(conn.read_u8().await.unwrap());
        }
        let request = std::str::from_utf8(&bytes).unwrap();
        assert!(request.starts_with("POST /repos/acme/widgets/actions/runs/42/cancel "));
        let auth = request
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .unwrap()
            .1
            .trim();
        assert!(
            auth.strip_prefix("Bearer ")
                .is_some_and(|v| v.as_bytes() == expected.as_slice())
        );
        conn.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
        conn.shutdown().await.unwrap();
    });
    (network, provision, task)
}
