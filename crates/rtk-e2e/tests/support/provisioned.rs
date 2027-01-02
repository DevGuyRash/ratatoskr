//! Shipped daemons provisioned the way an operator's deployment is before `rtk up`: one org, its
//! declarations about their devices, a standalone broker that trusts it, and the KT bootstrap.
//! Several daemons know each other's identity beforehand, as principals of one org's directory do.
//! No right is conferred and nobody is a member of anything.
#![allow(dead_code)]
use crate::common::{Env, Stores, write_config_for};
use crate::support::{Daemon, Process, WAIT, completed};
use rtk_api::dto::{ProposalRequest, Rce};
use rtk_api::ops;
use rtk_crypto::{FileKeyStore, KeyStore, SigningKey};
use rtk_kt::{KtEntry, LookupIdentifier, TransparencySigningKey};
use rtk_proto::Signed;
use rtk_sdk::{MemberPosture, PrincipalFacts};
use rtk_types::{DurationMs, Generation, Timestamp};
use rtkd_core::endpoint::{EndpointRuntime, EnrollAs, RemoteBrokerProvision};
use std::path::Path;
#[path = "../../../rtkd-core/tests/support/static_kt.rs"]
mod static_kt;

/// The keys of the org, which its first daemon made and every other one of it is given.
const ORG_KEYS: [&str; 3] = [
    "daemon-org-root",
    "daemon-identity-authority",
    "daemon-release-signer",
];

/// The key store of the daemon in `state`, once whoever held it has let go of it.
pub async fn keys(state: &Path) -> FileKeyStore {
    let directory = state.join("endpoint");
    rtk_ipc::ensure_secure_socket_dir(&directory).unwrap();
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let file = directory.join("keys.rce");
    let unlock = || rtk_crypto::Unlock::MachineKey(&key);
    if !file.exists() {
        return FileKeyStore::create(&file, unlock(), Default::default(), &machine).unwrap();
    }
    tokio::time::timeout(WAIT, async {
        loop {
            match FileKeyStore::open(&file, unlock(), &machine) {
                Ok(store) => return store,
                Err(rtk_crypto::KeyStoreError::InUse) => tokio::task::yield_now().await,
                Err(error) => panic!("endpoint key store: {error}"),
            }
        }
    })
    .await
    .unwrap()
}

/// The org declares that the controller keys of `identity` are kept apart from its host, which a
/// multi-party space asks of whoever creates it or decides who is in it (§25 F1).
fn declared(
    identity: &rtk_sdk::Identity,
    root: &SigningKey,
    now: Timestamp,
    valid_for: DurationMs,
) -> Signed<MemberPosture> {
    let separation = rtk_types::ControllerSeparation::Cc2;
    let credential = &identity.credential.statement;
    let controllers = credential.controller_set.as_ref().unwrap().keys();
    let posture = MemberPosture {
        principal: credential.principal_id,
        device: identity.certificate.statement.device,
        generation: Generation(1),
        at: now,
        expires: now.saturating_add(valid_for),
        declaration: rtk_policy::MemberDeclaration {
            controller_separation: separation,
            ..Default::default()
        },
        controllers: controllers
            .iter()
            .cloned()
            .map(|key| rtk_sdk::ControllerLocation {
                key,
                separation,
                on_agent_host: false,
            })
            .collect(),
        issued: None,
    };
    Signed::sign(posture, root).unwrap()
}

fn entry(identity: &rtk_sdk::Identity) -> KtEntry {
    let credential = &identity.credential.statement;
    KtEntry {
        principal: credential.principal_id,
        devices: vec![identity.certificate.statement.clone()],
        custodian_keys: vec![],
        credentials: vec![credential.clone()],
        controller_set: credential.controller_set.clone(),
        attributes: vec![],
    }
}

/// What the org's directory says of `identities`, with each one's place in the log that
/// [`static_kt::pin`] has the daemons pin, co-signed by its witnesses.
fn directory(identities: &[rtk_sdk::Identity], now: Timestamp) -> Vec<PrincipalFacts> {
    use rtk_kt::{CheckpointNote, Cosignature, LookupResult, NoteRole, TransparencyLog, VrfKey};
    let vrf = VrfKey::from_secret(&[0x32; 32]);
    let mut log = TransparencyLog::open("rtkd/kt", vrf, rtk_kt::MemoryStore::new()).unwrap();
    for identity in identities {
        let of = LookupIdentifier::Principal(identity.credential.statement.principal_id);
        log.append(of, entry(identity), now).unwrap();
    }
    let key = |name: String, role, seed: u8| {
        TransparencySigningKey::from_seed(name, role, &[seed; 32]).unwrap()
    };
    let signer = key(rtk_broker::KT_KEY_NAME.into(), NoteRole::Log, 0x31);
    let mut checkpoint = CheckpointNote::sign(log.head(), &signer).unwrap();
    for seed in [1, 2] {
        let witness = key(format!("daemon-witness-{seed}"), NoteRole::Witness, seed);
        let signature = Cosignature::sign(&witness, &checkpoint, now)
            .unwrap()
            .to_note_signature(&witness.public_key());
        checkpoint = checkpoint.with_signature(signature).unwrap();
    }
    identities
        .iter()
        .map(|identity| {
            let of = LookupIdentifier::Principal(identity.credential.statement.principal_id);
            let LookupResult::Found(lookup) = log.lookup(of).unwrap() else {
                panic!("a recorded identity");
            };
            PrincipalFacts {
                credential: identity.credential.clone(),
                authority: identity.authority.clone(),
                chain: vec![rtk_sdk::ChainEntry {
                    proof: rtk_identity::DeviceProof::Enrollment,
                    certificate: identity.certificate.clone(),
                    signer: identity.certificate_signer,
                }],
                recovery_key: None,
                recovery_binding: None,
                recovery_changes: vec![],
                kt: vec![rtk_sdk::KtProof {
                    checkpoint: checkpoint.clone(),
                    lookup: *lookup,
                }],
                removals: vec![],
                rotations: vec![],
            }
        })
        .collect()
}

/// This principal lets others of its org invite it and share a space with it without asking its
/// human each time.
async fn trusts_its_org(
    runtime: &EndpointRuntime,
    org: rtk_types::OrgId,
    now: Timestamp,
    lifetime: DurationMs,
) {
    use rtk_proto::{
        ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    };
    let rules = [
        ConsentAction::Contact,
        ConsentAction::Admission,
        ConsentAction::SpacePosture,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
        ConsentAction::Mention,
        ConsentAction::ReplyNotification,
    ]
    .into_iter()
    .map(|action| {
        let expires = Some(now.saturating_add(lifetime));
        ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            expires,
            false,
            None,
            None,
        )
        .unwrap()
    })
    .collect();
    let manifest = ConsentManifest {
        principal: runtime.principal(),
        version: 1,
        base_version: None,
        rules,
        issued_at: now,
    };
    let policy = rtk_policy::AgentConsentPolicy {
        own_org: Some(org),
        ..Default::default()
    };
    runtime
        .endpoint()
        .configure_consent(Some(manifest), Some(policy))
        .await
        .unwrap();
}

/// One daemon with `config` attached to a standalone broker.
pub async fn provisioned(env: &Env, config: &str) -> (Daemon, Process, String) {
    let (mut daemons, broker, remote) = team(env, &[config]).await;
    (daemons.remove(0), broker, remote)
}

/// [`provisioned`], where the daemon is a person's and not an agent's. Their org declares that they
/// are `separated`: they may create a group, and decide on another device than this one.
pub async fn provisioned_person(env: &Env, separated: bool) -> (Daemon, Process, String) {
    let person = (EnrollAs::Person, separated);
    let (mut daemons, broker, remote) = deployment(env, &[""], true, None, &person).await;
    (daemons.remove(0), broker, remote)
}

/// One daemon for each of `configs`, all of one org and attached to one standalone broker.
pub async fn team(env: &Env, configs: &[&str]) -> (Vec<Daemon>, Process, String) {
    deployment(env, configs, true, None, &(EnrollAs::Agent, true)).await
}

/// As [`team`], but of people, whom a transparent space may ask in (Appendix F3). The broker's
/// operator names one of them, by index, as its moderator (§13.1).
pub async fn moderated_team(
    env: &Env,
    configs: &[&str],
    moderator: usize,
) -> (Vec<Daemon>, Process, String) {
    deployment(
        env,
        configs,
        true,
        Some(moderator),
        &(EnrollAs::Person, true),
    )
    .await
}

/// Two people introduced by the broker's log through the ordinary DM workflow.
pub async fn direct_pair(env: &Env) -> (Vec<Daemon>, Process, String) {
    deployment(env, &["", ""], false, Some(0), &(EnrollAs::Person, true)).await
}

/// As [`team`], but no daemon was told who the others are.
pub async fn strangers(env: &Env, configs: &[&str]) -> (Vec<Daemon>, Process, String) {
    deployment(env, configs, false, None, &(EnrollAs::Agent, true)).await
}

/// The key of the device `daemon` runs on, with which its human answers a ceremony elsewhere. The
/// daemon is stopped while the key is read.
pub async fn device_key(daemon: &mut Daemon) -> SigningKey {
    drop(daemon.process.take());
    let key = keys(daemon.state.path())
        .await
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    daemon.restart().await;
    key
}

/// An organization-enrolled service outside every space. It needs no KT
/// bootstrap on the original broker (§4.2).
pub async fn outside_service(daemon: &mut Daemon) -> crate::common::Identity {
    use rtk_crypto::{KeyClass, OsRng};
    use rtk_proto::{Admitter, PrincipalKind};
    drop(daemon.process.take());
    let authority = keys(daemon.state.path())
        .await
        .signing_key(ORG_KEYS[1])
        .unwrap()
        .unwrap();
    let identity = daemon.public_bootstrap().identity;
    let mut credential = identity.credential.statement;
    let mut certificate = identity.certificate.statement;
    let nonce = crate::common::random16();
    let principal = rtk_proto::PrincipalCredential::id_for_home(credential.org, nonce);
    credential.home_nonce = Some(nonce);
    let device = rtk_types::DeviceId::from_bytes(crate::common::random16());
    let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    credential.principal_id = principal;
    credential.kind = PrincipalKind::Service;
    credential.controller_set = None;
    certificate.principal = principal;
    certificate.device = device;
    certificate.device_key = key.verifying_key();
    certificate.admitted_by = Admitter::OrgEnrollment(credential.org);
    daemon.restart().await;
    crate::common::Identity {
        principal,
        device,
        key,
        certificate: Signed::sign(certificate, &authority).unwrap(),
        credential: Signed::sign(credential, &authority).unwrap(),
    }
}

/// What a human sees of `proposal` at `daemon`, and their confirmation of it, signed elsewhere
/// with the key of `device`.
pub async fn confirmed(
    daemon: &Daemon,
    key: &SigningKey,
    device: rtk_types::DeviceId,
    proposal: rtk_types::ProposalId,
) -> (
    rtk_proto::Proposal,
    String,
    Rce<Signed<rtk_proto::CeremonyConfirmation>>,
) {
    let request = ProposalRequest { proposal };
    let view = completed(daemon.call::<ops::ProposalGet>(&request).await)
        .proposal
        .decode()
        .unwrap();
    let rendered = rtk_sdk::render_proposal(&view).unwrap();
    let confirmation = Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: view.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device,
            confirmed_at: daemon.now(),
        },
        key,
    )
    .unwrap();
    (view, rendered.text, Rce::new(&confirmation).unwrap())
}

async fn deployment(
    env: &Env,
    configs: &[&str],
    introduced: bool,
    moderator: Option<usize>,
    enrollment: &(EnrollAs, bool),
) -> (Vec<Daemon>, Process, String) {
    deployment_with_faults(
        env,
        configs,
        introduced,
        moderator,
        enrollment,
        (None, ""),
        None,
        None,
        None,
    )
    .await
}

pub async fn restricted_team(
    env: &Env,
    configs: &[&str],
    faults: &str,
) -> (Vec<Daemon>, Process, String) {
    deployment_with_faults(
        env,
        configs,
        true,
        None,
        &(EnrollAs::Agent, true),
        (Some(faults), ""),
        None,
        None,
        None,
    )
    .await
}

/// PRD §21.3: the same two agents with an independent journal and a second trusted
/// organization whose operator can revoke a device while both agents are off.
/// For PB4 add an independent reader and, when enrolling a real second
/// device, pin the live log and let the devices declare custody. A static
/// declaration of separation would preclude first enrollment.
pub async fn journal_team(
    env: &Env,
    enroll_device: bool,
    configure: &(dyn Fn(&Path) + Sync),
) -> (Vec<Daemon>, Process, String) {
    deployment_with_faults(
        env,
        if enroll_device {
            &["", "", ""]
        } else {
            &["", ""]
        },
        !enroll_device,
        None,
        &(EnrollAs::Agent, !enroll_device),
        (None, ""),
        None,
        Some(configure),
        None,
    )
    .await
}

/// A founder, a member who will be left out, and two deputies. The
/// second deputy is an agent with its own controller and device.
pub async fn recovery_team(env: &Env) -> (Vec<Daemon>, Process, String) {
    deployment_with_faults(
        env,
        &[""; 4],
        true,
        Some(0),
        &(EnrollAs::Person, true),
        (None, ""),
        Some(AgentDevice::Standalone(3)),
        None,
        None,
    )
    .await
}

pub async fn strangers_with_rates(env: &Env, rates: &str) -> (Vec<Daemon>, Process, String) {
    deployment_with_faults(
        env,
        &[""],
        false,
        None,
        &(EnrollAs::Agent, true),
        (None, rates),
        None,
        None,
        None,
    )
    .await
}

/// The second installation belongs to somebody outside the group.
/// Only their named agent joins, with its own device and endpoint.
pub async fn named_team(env: &Env) -> (Vec<Daemon>, Process, String) {
    deployment_with_faults(
        env,
        &["", ""],
        true,
        Some(0),
        &(EnrollAs::Person, true),
        (None, ""),
        Some(AgentDevice::Named),
        None,
        None,
    )
    .await
}

/// Two known agents whose devices can observe the broker's current head directly.
pub async fn watched_team(
    env: &Env,
    config: &str,
    witnesses: &rtk_broker::witnessing::JournalWitnessing,
) -> (Vec<Daemon>, Process, String) {
    deployment_with_faults(
        env,
        &[config, config],
        true,
        None,
        &(EnrollAs::Agent, true),
        (None, ""),
        None,
        None,
        Some(witnesses),
    )
    .await
}

#[derive(Clone, Copy)]
enum AgentDevice {
    Standalone(usize),
    Named,
}

#[allow(clippy::too_many_arguments)]
async fn deployment_with_faults(
    env: &Env,
    configs: &[&str],
    introduced: bool,
    moderator: Option<usize>,
    (who, separated): &(EnrollAs, bool),
    (faults, broker_extra): (Option<&str>, &str),
    agent: Option<AgentDevice>,
    journal: Option<&(dyn Fn(&Path) + Sync)>,
    witnesses: Option<&rtk_broker::witnessing::JournalWitnessing>,
) -> (Vec<Daemon>, Process, String) {
    let mut states: Vec<tempfile::TempDir> = Vec::new();
    let mut identities = Vec::new();
    let mut anchor = None;
    let mut now = Timestamp::from_millis(0);
    for config in configs {
        let state = tempfile::tempdir().unwrap();
        std::fs::write(state.path().join("daemon.toml"), config).unwrap();
        if let Some(first) = states.first() {
            let (org, own) = (keys(first.path()).await, keys(state.path()).await);
            for name in ORG_KEYS {
                let key = org.signing_key(name).unwrap().unwrap();
                own.put_signing_key(name, &key).unwrap();
            }
            std::fs::copy(
                first.path().join("daemon.org"),
                state.path().join("daemon.org"),
            )
            .unwrap();
        }
        let enroll = if matches!(agent,Some(AgentDevice::Standalone(i)) if i == states.len()) {
            &EnrollAs::Agent
        } else {
            who
        };
        let runtime = EndpointRuntime::open_as(state.path(), enroll)
            .await
            .unwrap();
        now = runtime.endpoint().now();
        identities.push(runtime.endpoint().identity().await.unwrap());
        if anchor.is_none() {
            anchor = Some(runtime.broker_anchor().await.unwrap());
        }
        drop(runtime);
        states.push(state);
    }
    // Provision the named agent through the installation's ordinary
    // enrollment. The daemon finishes its first setup on launch (§4.9).
    let named = if matches!(agent, Some(AgentDevice::Named)) {
        let host = states.last().unwrap().path();
        drop(keys(host).await);
        let owner = EndpointRuntime::open(host).await.unwrap();
        let dir = host
            .join("agents")
            .join(rtk_types::PrincipalId::from_bytes(crate::common::random16()).to_string());
        rtk_ipc::ensure_secure_socket_dir(host.join("agents")).unwrap();
        rtk_ipc::ensure_secure_socket_dir(&dir).unwrap();
        std::fs::write(dir.join("name"), "courier").unwrap();
        std::fs::write(dir.join("unfinished"), b"").unwrap();
        let member = EndpointRuntime::open_agent(&dir, &owner, None)
            .await
            .unwrap();
        now = member.endpoint().now();
        identities.push(member.endpoint().identity().await.unwrap());
        Some(dir)
    } else {
        None
    };
    let anchor = anchor.unwrap();
    let root = keys(states[0].path())
        .await
        .signing_key(ORG_KEYS[0])
        .unwrap()
        .unwrap();

    let broker_state = env.path("provisioned-broker");
    std::fs::create_dir_all(&broker_state).unwrap();
    for (index, identity) in identities.iter().enumerate() {
        std::fs::write(
            broker_state.join(format!("kt-bootstrap-{index}.rce")),
            rtk_codec::to_vec(&entry(identity)).unwrap(),
        )
        .unwrap();
    }
    let broker_key = rtk_broker::BrokerKeys::load_or_create(&broker_state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let mut anchors = vec![&anchor];
    if journal.is_some() {
        anchors.push(&env.org.anchor);
    }
    let broker_config = write_config_for(
        env,
        &broker_state,
        &Stores::main(env),
        &anchors,
        broker_extra,
    );
    if let Some(watched) = witnesses {
        let text = std::fs::read_to_string(&broker_config).unwrap();
        let text = text.replace(
            "[journal.authority]",
            "[journal]\nwitnessing = \"witnessing.rce\"\n[journal.authority]",
        );
        std::fs::write(&broker_config, text).unwrap();
        std::fs::write(
            broker_state.join("witnessing.rce"),
            rtk_codec::to_vec(watched).unwrap(),
        )
        .unwrap();
    }
    if let Some(configure) = journal {
        configure(&broker_config);
    }
    if let Some(index) = moderator {
        let who = identities[index].credential.statement.principal_id;
        let named = format!("[operator]\nmoderators = [\"{who}\"]\n");
        let text = std::fs::read_to_string(&broker_config).unwrap();
        std::fs::write(&broker_config, text.replace("[operator]\n", &named)).unwrap();
    }
    // Strangers know each other by the broker's own log alone, which its operator hands out with the
    // broker's address, as for a shipped server.
    // The mixed team must still be able to obtain witnessed lookups
    // after several days. Use the actual service throughout that journey.
    let log = (!introduced || agent.is_some()).then(|| {
        let text = std::fs::read_to_string(&broker_config).unwrap();
        let own = text.replacen("[state]\n", "[state]\nmember_operated_log = true\n", 1);
        assert_ne!(text, own);
        std::fs::write(&broker_config, own).unwrap();
        rtk_sdk::local_broker::kt_trust(&broker_state).unwrap()
    });
    let (broker, address, mode) =
        Process::broker(&broker_config, &env.path("captures"), faults, false).await;
    assert_eq!(mode, "Serving");
    let remote = RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://{address}/v1/ws"),
        ca: env.ca.cert_der().to_vec(),
        broker: broker_key,
        anchor,
        addresses: vec![address.ip()],
        behind_proxy: false,
    };

    // The deployment hands every endpoint its org's declarations while attached to its broker,
    // before the daemon runs. One daemon alone has nobody to know.
    let known = if introduced && configs.len() > 1 {
        directory(&identities, now)
    } else {
        Vec::new()
    };
    let mut daemons = Vec::new();
    for (index, state) in states.into_iter().enumerate() {
        std::fs::write(
            state.path().join("remote-broker.rce"),
            rtk_codec::to_vec(&remote).unwrap(),
        )
        .unwrap();
        if let Some(watched) = witnesses {
            static_kt::pin_live(
                state.path(),
                &remote,
                rtk_sdk::local_broker::kt_trust(&broker_state).unwrap(),
                watched,
            );
        } else if !known.is_empty() && log.is_none() {
            static_kt::pin(state.path());
        }
        if let Some(log) = &log {
            let log = rtk_codec::to_vec(log).unwrap();
            std::fs::write(state.path().join("kt-trust.rce"), log).unwrap();
        }
        drop(keys(state.path()).await);
        let runtime = EndpointRuntime::open(state.path()).await.unwrap();
        runtime.start_remote_broker(&remote.endpoint).await.unwrap();
        let endpoint = runtime.endpoint();
        if known.is_empty() && *separated {
            let posture = declared(&identities[index], &root, now, DurationMs::from_days(1));
            endpoint.record_posture(posture).await.unwrap();
            if moderator == Some(index) {
                // The direct pair's owner also previews an email notice.
                // This does not approve contact or bypass the DM airlock.
                endpoint
                    .set_agent_policy(rtk_policy::AgentConsentPolicy {
                        approved_destinations: ["email".to_owned()].into(),
                        ..Default::default()
                    })
                    .await
                    .unwrap();
            }
        } else if !known.is_empty() {
            // Authenticate the same organization and allow contact through
            // day three. Only the deputies' administrative role should lapse.
            let lifetime = DurationMs::from_days(if agent.is_some() { 4 } else { 1 });
            let live = if witnesses.is_some() {
                let source = runtime.kt_source().await.unwrap();
                static_kt::observe(&runtime, &source).await;
                Some(source)
            } else {
                log.as_ref().map(|_| {
                    let broker = format!("https://{address}");
                    let network = crate::support::local_https(remote.ca.clone(), &broker);
                    rtk_sdk::KtSource { broker, network }
                })
            };
            let introduce = async |runtime: &EndpointRuntime| {
                let endpoint = runtime.endpoint();
                for (facts, identity) in known.iter().zip(&identities) {
                    let mut facts = facts.clone();
                    if live.is_some() {
                        facts.kt.clear();
                    }
                    endpoint.record_principal(facts).await.unwrap();
                    if let Some(log) = &live {
                        endpoint
                            .refresh_principal_kt(log, identity.credential.statement.principal_id)
                            .await
                            .unwrap();
                    }
                    let posture = declared(identity, &root, now, lifetime);
                    endpoint.record_posture(posture).await.unwrap();
                }
                trusts_its_org(runtime, remote.anchor.org, now, lifetime).await;
            };
            introduce(&runtime).await;
            if let Some(dir) = &named
                && dir.starts_with(state.path())
            {
                let member = EndpointRuntime::reopen_agent(dir, &runtime).await.unwrap();
                member.attach_with(&runtime).await.unwrap();
                introduce(&member).await;
                member
                    .sequencer()
                    .await
                    .unwrap()
                    .register_endpoint_state()
                    .await
                    .unwrap();
                member.shutdown().await;
            }
        }
        let client = runtime.sequencer().await.unwrap();
        client.register_endpoint_state().await.unwrap();
        client.stop().await.unwrap();
        drop(client);
        runtime.stop_monitoring().await;
        drop(runtime);
        drop(keys(state.path()).await);
        daemons.push(Daemon::resume(state).await);
    }
    (daemons, broker, remote.endpoint)
}
