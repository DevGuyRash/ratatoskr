//! Who may not be given a secret (PRD §7.11 "Relaying a secret", §17.5): a person's `secret.put`
//! through their daemon, with the custodian process it supervises, for agents whose custody does
//! not allow it. Each is refused with its exact outcome before anything is sealed or prepared.
//! What an agent whose custody allows it receives, uses and relays needs a custodian apart from
//! it, which only an installed system has.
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
use rtk_crypto::OsRng;
use rtk_custodian::protocol::GateCall;
use rtk_custodian::remote::serve_remote;
use rtk_custodian::{CellBackend, ConformanceInput, Custodian, CustodianConfig, StoreConfig};
use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, JoinDecision, SpaceKind};
use rtk_secrets::custody::Conformance;
use rtk_testkit::TestCa;
use rtk_types::{
    CustodianClass, DurationMs, EnforcementClass, HasOutcome, KeyCustody, Outcome, PrincipalId,
    SpaceId,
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

/// A custodian behind mutually authenticated TLS whose statement earned SC-1, as a daemon reaches
/// it. It runs on this very machine, which nothing about it shows.
async fn separate_custodian(directory: &std::path::Path) -> CustodianPeer {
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
    CustodianPeer::Remote(Arc::new(remote))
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

/// What a person's `rtk secret put` says of a credential for `recipient` alone.
fn credential(space: SpaceId, recipient: PrincipalId) -> Value {
    let golden: Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = json!(space);
    metadata["display_name"] = "deploy token".into();
    metadata["origin"] = "import".into();
    metadata["recipients"] = json!([recipient]);
    metadata["value_len"] = 64.into();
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
    policy["budget"] = json!({
        "mode": "partitioned",
        "uses": 1,
        "slices": [{"recipient": recipient, "size": 1}],
    });
    policy["expiry"] =
        json!(rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_days(30)));
    policy["q_l"] = 16.into();
    policy["require_charged"] = false.into();
    metadata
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
    let peer = separate_custodian(apart.path()).await;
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
            "a custodian not known to run on another machine",
        ),
    ] {
        let reply = person
            .daemon
            .call::<ops::SecretPut>(&SecretPutRequest {
                source: Default::default(),
                metadata: serde_json::from_value(credential(space, recipient)).unwrap(),
                generate: None,
                exchange: None,
                rotates: None,
            })
            .await
            .reply;
        assert!(
            matches!(&reply, Reply::Reported { outcome: found, .. } if *found == outcome),
            "{what}: {reply:?}"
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
