#![allow(dead_code)]
#[path = "static_kt.rs"]
pub mod static_kt;
use rtk_crypto::{
    FileKeyStore, KeyClass, KeyStore, MachineId, MachineKey, SeededRng, SigningKey, Unlock,
};
use rtk_env::{Clock, SystemClock};
use rtk_kt::{
    CheckpointNote, Cosignature, KtEntry, LookupIdentifier, LookupResult, MemoryStore, NoteRole,
    TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    Signed,
};
use rtk_sdk::{AuthorityFeeds, ChainEntry, PrincipalFacts};
use rtk_types::{DurationMs, Generation, HasOutcome, SpaceId};
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};
use std::{path::Path, sync::Arc, time::Duration};

pub const WAIT: Duration = Duration::from_secs(30);
/// How long a reopen waits for whoever held the key store before to let go of it. The store is
/// exclusive and never bypassed, and its lock can outlive its holder for a moment: a program that
/// another thread of this process starts meanwhile holds the lock file open until it execs. The
/// wait counts from when the store is first found held, and does not include the time an open
/// itself takes. That is the disk's: opening a store or a runtime syncs files, and on a disk that
/// other jobs write to one open took 25 seconds with the store free the whole time. That is no
/// wait for a holder, and an open that is slow is no reason to fail.
#[derive(Default)]
struct Released(Option<std::time::Instant>);
impl Released {
    /// Try again in a moment, unless the store has been found held for longer than [`WAIT`].
    async fn retry(&mut self, what: &str) {
        let since = *self.0.get_or_insert_with(std::time::Instant::now);
        assert!(since.elapsed() < WAIT, "{what} for {WAIT:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
/// The key store in `path`, opened or created once whoever held it before has let go of it.
pub async fn keys(path: &Path) -> Arc<FileKeyStore> {
    let mut held = Released::default();
    loop {
        match try_keys(path) {
            Ok(store) => break store,
            Err(rtk_crypto::KeyStoreError::InUse) => {
                held.retry("the endpoint keystore is still held").await
            }
            Err(error) => panic!("endpoint keystore: {error}"),
        }
    }
}
/// The daemon key store under `path`; `InUse` while a running daemon holds it.
pub fn try_keys(path: &Path) -> Result<Arc<FileKeyStore>, rtk_crypto::KeyStoreError> {
    let dir = path.join("endpoint");
    rtk_ipc::ensure_secure_socket_dir(&dir).unwrap();
    let machine = MachineId::detect().unwrap();
    let key = MachineKey::load_or_create(&dir.join("machine.key")).unwrap();
    Ok(Arc::new(if dir.join("keys.rce").exists() {
        FileKeyStore::open(&dir.join("keys.rce"), Unlock::MachineKey(&key), &machine)?
    } else {
        FileKeyStore::create(
            &dir.join("keys.rce"),
            Unlock::MachineKey(&key),
            Default::default(),
            &machine,
        )?
    }))
}
/// The runtime in `dir`, opened once whoever held its key store before has let go of it. The lock
/// is never bypassed, and any other failure fails the test.
pub async fn open_runtime(dir: &Path) -> EndpointRuntime {
    let mut held = Released::default();
    loop {
        match EndpointRuntime::open(dir).await {
            Ok(runtime) => break runtime,
            Err(rtkd_core::Error::Explained { reason, .. })
                if reason.ends_with(&rtk_crypto::KeyStoreError::InUse.to_string()) =>
            {
                held.retry("the endpoint is still refused its key store")
                    .await
            }
            Err(error) => panic!("open the endpoint: {error}"),
        }
    }
}
pub async fn until(mut check: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
}
/// `owner` admits `joiner` to `space`, and `watching` has applied the change.
pub async fn admit(
    owner: &EndpointRuntime,
    joiner: &EndpointRuntime,
    watching: &EndpointRuntime,
    space: SpaceId,
) {
    let invitation = owner
        .endpoint()
        .invite(space, joiner.principal())
        .await
        .unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = joiner
        .endpoint()
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("the invitee's manifest allows the join")
    };
    let pending = owner.endpoint().admit(*offer).await.unwrap();
    owner
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    joiner
        .endpoint()
        .accept_welcome(owner.endpoint().welcome(pending).await.unwrap())
        .await
        .unwrap();
    until(async || joiner.endpoint().create_space_locator(space).await.is_ok()).await;
    until(async || {
        watching
            .endpoint()
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&joiner.principal())
    })
    .await;
}

pub struct Fixture {
    pub dirs: Vec<tempfile::TempDir>,
    pub members: Vec<Arc<EndpointRuntime>>,
    pub space: SpaceId,
    pub broker: rtk_sdk::local_broker::LocalSequencer,
    pub address: String,
    pub working: SigningKey,
    pub recovery: SigningKey,
    pub devices: Vec<SigningKey>,
    pub broker_signer: SigningKey,
    pub feeds: AuthorityFeeds,
    /// The org keys every member's daemon holds: its root, identity authority and release signer.
    pub shared_keys: Vec<(&'static str, SigningKey)>,
    /// The log that every member pins.
    pub log: std::sync::Mutex<TransparencyLog<MemoryStore>>,
}
/// The system clock, held at one instant while paused: a broker reading it sequences
/// everything journaled meanwhile in that one millisecond.
#[derive(Clone, Default)]
pub struct PausableClock(Arc<std::sync::Mutex<Option<rtk_types::Timestamp>>>);

impl PausableClock {
    /// Hold the clock at the present instant, which it returns.
    pub fn pause(&self) -> rtk_types::Timestamp {
        let now = SystemClock.now();
        *self.0.lock().unwrap() = Some(now);
        now
    }

    /// Let the clock follow the system clock again.
    pub fn resume(&self) {
        *self.0.lock().unwrap() = None;
    }
}

impl Clock for PausableClock {
    fn now(&self) -> rtk_types::Timestamp {
        self.0.lock().unwrap().unwrap_or_else(|| SystemClock.now())
    }
}

const TEAM: rtk_policy::SpaceTemplate = rtk_policy::SpaceTemplate::Team;

impl Fixture {
    pub async fn new() -> Self {
        Self::with_members(3).await
    }
    /// The fixture with `count` member daemons (at least two), the first two in its space.
    pub async fn with_members(count: usize) -> Self {
        Self::with_broker_clock(count, Arc::new(SystemClock)).await
    }
    /// [`Fixture::new`] with a community space, whose holders of `admit` answer join requests.
    pub async fn community() -> Self {
        let template = rtk_policy::SpaceTemplate::Community;
        Self::build(3, &[], Arc::new(SystemClock), |_, _| true, template, false).await
    }
    /// [`Self::community`], where the first member is a person.
    pub async fn community_of_a_person() -> Self {
        let template = rtk_policy::SpaceTemplate::Community;
        Self::build(3, &[0], Arc::new(SystemClock), |_, _| true, template, false).await
    }
    /// The fixture with `count` member daemons, those at `humans` enrolled as human principals.
    /// Every other member is an agent.
    pub async fn with_humans(count: usize, humans: &[usize]) -> Self {
        Self::build(
            count,
            humans,
            Arc::new(SystemClock),
            |_, _| true,
            TEAM,
            false,
        )
        .await
    }
    /// The fixture with `count` member daemons whose broker reads `clock`.
    pub async fn with_broker_clock(count: usize, clock: Arc<dyn Clock>) -> Self {
        Self::build(count, &[], clock, |_, _| true, TEAM, false).await
    }
    /// The fixture whose last member the others never met: no identity facts of it are held
    /// anywhere but at itself, and it holds none of theirs.
    pub async fn with_stranger(count: usize) -> Self {
        Self::build(
            count,
            &[],
            Arc::new(SystemClock),
            |i, j| (i == count - 1) == (j == count - 1),
            TEAM,
            true,
        )
        .await
    }
    /// W4 uses pairwise spaces. Both the sender and the daemon owner know every agent in their group.
    pub async fn storm(groups: usize, width: usize) -> Self {
        Self::build(
            groups * width,
            &[],
            Arc::new(SystemClock),
            |i, j| i == j || (i / width == j / width && (i % width <= 1 || j % width <= 1)),
            TEAM,
            false,
        )
        .await
    }
    async fn build(
        count: usize,
        humans: &[usize],
        clock: Arc<dyn Clock>,
        acquainted: impl Fn(usize, usize) -> bool,
        template: rtk_policy::SpaceTemplate,
        live_log: bool,
    ) -> Self {
        Self::build_on(count, humans, clock, acquainted, template, live_log, None).await
    }

    pub async fn with_witnesses(
        first: tempfile::TempDir,
        witnesses: rtk_broker::witnessing::JournalWitnessing,
    ) -> Self {
        Self::build_on(
            3,
            &[1],
            Arc::new(SystemClock),
            |_, _| true,
            TEAM,
            true,
            Some((first, witnesses)),
        )
        .await
    }

    async fn build_on(
        count: usize,
        humans: &[usize],
        clock: Arc<dyn Clock>,
        acquainted: impl Fn(usize, usize) -> bool,
        template: rtk_policy::SpaceTemplate,
        live_log: bool,
        watched: Option<(tempfile::TempDir, rtk_broker::witnessing::JournalWitnessing)>,
    ) -> Self {
        let (first, witnesses) = watched.unzip();
        let dirs: Vec<_> = first
            .into_iter()
            .chain(std::iter::repeat_with(|| tempfile::tempdir().unwrap()))
            .take(count)
            .collect();
        let a = Arc::new(EndpointRuntime::open(dirs[0].path()).await.unwrap());
        let anchor = a.broker_anchor().await.unwrap();
        drop(a);
        let shared = keys(dirs[0].path()).await;
        let root = shared.signing_key("daemon-org-root").unwrap().unwrap();
        let working = shared
            .signing_key("daemon-working-controller")
            .unwrap()
            .unwrap();
        let recovery = shared
            .signing_key("daemon-recovery-controller")
            .unwrap()
            .unwrap();
        let mut devices = vec![shared.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap()];
        let shared_keys: Vec<_> = [
            "daemon-org-root",
            "daemon-identity-authority",
            "daemon-release-signer",
        ]
        .into_iter()
        .map(|name| (name, shared.signing_key(name).unwrap().unwrap()))
        .collect();
        drop(shared);
        let directory = dirs[0].path().join("broker");
        rtk_sdk::local_broker::prepare(&directory, anchor.clone(), 34999).unwrap();
        let provision = RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: "wss://127.0.0.1:1/v1/ws".into(),
            ca: std::fs::read(directory.join("tls.der")).unwrap(),
            broker: rtk_sdk::local_broker::key(&directory).unwrap(),
            anchor: anchor.clone(),
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            behind_proxy: false,
        };
        std::fs::write(
            dirs[0].path().join("remote-broker.rce"),
            rtk_codec::to_vec(&provision).unwrap(),
        )
        .unwrap();
        // Strangers must authenticate the lookup that the running broker serves.
        // The other fixtures issue their own proofs against a separate test log.
        let pin = |dir: &Path| {
            if let Some(watched) = &witnesses {
                static_kt::pin_live(
                    dir,
                    &provision,
                    rtk_sdk::local_broker::kt_trust(&directory).unwrap(),
                    watched,
                );
            } else if live_log {
                let trust = rtk_sdk::local_broker::kt_trust(&directory).unwrap();
                std::fs::write(dir.join("kt-trust.rce"), rtk_codec::to_vec(&trust).unwrap())
                    .unwrap();
            } else {
                static_kt::pin(dir);
            }
        };
        pin(dirs[0].path());
        let mut members = vec![Arc::new(open_runtime(dirs[0].path()).await)];
        for dir in &dirs[1..] {
            let store = keys(dir.path()).await;
            for (name, key) in &shared_keys {
                store.put_signing_key(name, key).unwrap();
            }
            drop(store);
            std::fs::write(dir.path().join("daemon.org"), anchor.org.as_bytes()).unwrap();
            std::fs::write(
                dir.path().join("remote-broker.rce"),
                rtk_codec::to_vec(&provision).unwrap(),
            )
            .unwrap();
            pin(dir.path());
            drop(open_runtime(dir.path()).await);
            let store = keys(dir.path()).await;
            devices.push(store.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap());
            drop(store);
            members.push(Arc::new(open_runtime(dir.path()).await));
        }
        let authority = &shared_keys
            .iter()
            .find(|(name, _)| *name == "daemon-identity-authority")
            .unwrap()
            .1;
        for human in humans {
            let endpoint = members[*human].endpoint();
            let mut identity = endpoint.identity().await.unwrap();
            let mut credential = identity.credential.statement;
            credential.kind = rtk_proto::PrincipalKind::Human;
            identity.credential = Signed::sign(credential, authority).unwrap();
            endpoint.install_identity(identity).await.unwrap();
        }
        let seed = zeroize::Zeroizing::new(std::fs::read(directory.join("broker.seed")).unwrap());
        let mut signing_seed = zeroize::Zeroizing::new([0; 32]);
        rtk_crypto::hkdf_sha256(
            b"ratatoskr.broker.keys/1",
            &seed,
            b"ratatoskr.broker.signing",
            &mut *signing_seed,
        )
        .unwrap();
        let broker_signer =
            SigningKey::generate(&mut SeededRng::from_seed(*signing_seed), KeyClass::Broker);
        assert_eq!(broker_signer.verifying_key(), provision.broker);
        let now = SystemClock.now();
        let mut log = TransparencyLog::open(
            "rtkd/kt",
            VrfKey::from_secret(&[0x32; 32]),
            MemoryStore::new(),
        )
        .unwrap();
        let mut facts = Vec::new();
        let mut postures = Vec::new();
        // Recording a peer's facts advances the observer's known head.
        // Make every lookup against the same complete roster, so the
        // first member's own observation cannot replay an earlier head.
        if !live_log {
            for member in &members {
                let (_, entry, _) = member.endpoint().monitoring_inputs().await.unwrap();
                log.append(LookupIdentifier::Principal(member.principal()), entry, now)
                    .unwrap();
            }
        }
        for member in &members {
            let identity = member.endpoint().identity().await.unwrap();
            let kt = if live_log {
                Vec::new()
            } else {
                vec![shown(&log, member.principal())]
            };
            facts.push(PrincipalFacts {
                credential: identity.credential.clone(),
                authority: identity.authority,
                chain: vec![ChainEntry {
                    proof: rtk_identity::DeviceProof::Enrollment,
                    certificate: identity.certificate,
                    signer: member.endpoint().device_key(),
                }],
                recovery_key: None,
                recovery_binding: None,
                recovery_changes: vec![],
                removals: vec![],
                rotations: Vec::new(),
                kt,
            });
            let set = identity
                .credential
                .statement
                .controller_set
                .as_ref()
                .unwrap();
            postures.push(
                Signed::sign(
                    rtk_sdk::MemberPosture {
                        principal: member.principal(),
                        device: member.device(),
                        generation: Generation(1),
                        at: now,
                        expires: now.saturating_add(DurationMs::from_days(30)),
                        declaration: rtk_policy::MemberDeclaration {
                            controller_separation: rtk_types::ControllerSeparation::Cc1,
                            ..Default::default()
                        },
                        controllers: set
                            .keys()
                            .iter()
                            .cloned()
                            .map(|key| rtk_sdk::ControllerLocation {
                                key,
                                separation: rtk_types::ControllerSeparation::Cc1,
                                on_agent_host: false,
                            })
                            .collect(),
                        issued: None,
                    },
                    &root,
                )
                .unwrap(),
            );
        }
        // Before publication this fixture has no authority journal entries. Starting at
        // genesis lets the native collector advance to its real heads after a restart.
        let feeds = AuthorityFeeds {
            revocation_head: Some((
                rtk_proto::FeedHead {
                    position: 0,
                    hash: [0; 32],
                },
                now,
            )),
            kt_head: Some(rtk_proto::KtTreeHead {
                tree_size: 0,
                root_hash: TransparencyLog::open(
                    "rtkd/kt",
                    VrfKey::from_secret(&[0x32; 32]),
                    MemoryStore::new(),
                )
                .unwrap()
                .head()
                .root,
            }),
            kt_at: Some(now),
            burn_head: Some((
                rtk_proto::FeedHead {
                    position: 0,
                    hash: [0; 32],
                },
                now,
            )),
            ..Default::default()
        };
        for (index, member) in members.iter().enumerate() {
            for (other, (facts, posture)) in facts.iter().zip(&postures).enumerate() {
                if !acquainted(index, other) {
                    continue;
                }
                member
                    .endpoint()
                    .record_principal(facts.clone())
                    .await
                    .unwrap();
                member
                    .endpoint()
                    .record_posture(posture.clone())
                    .await
                    .unwrap();
            }
            member
                .endpoint()
                .apply_feeds(Signed::sign(feeds.clone(), &broker_signer).unwrap())
                .await
                .unwrap();
            let rules = [
                ConsentAction::Contact,
                ConsentAction::Admission,
                ConsentAction::Dispatch,
                ConsentAction::Wake,
                ConsentAction::Secrets,
                ConsentAction::Mention,
                ConsentAction::ReplyNotification,
                ConsentAction::SpacePosture,
                ConsentAction::Derivatives,
                ConsentAction::Observation,
            ]
            .into_iter()
            .map(|action| {
                ConsentRule::new(
                    ConsentSubject::Anyone,
                    action,
                    ConsentDecision::Allow,
                    None,
                    ConsentScope::Global,
                    Some(now.saturating_add(DurationMs::from_days(30))),
                    false,
                    None,
                    None,
                )
                .unwrap()
            })
            .collect();
            member
                .endpoint()
                .configure_consent(
                    Some(ConsentManifest {
                        principal: member.principal(),
                        version: 1,
                        base_version: None,
                        rules,
                        // Standing for longer than the 30 days after which `consent.list` flags it.
                        issued_at: rtk_types::Timestamp::from_millis(
                            now.as_millis() - rtk_types::DurationMs::from_days(31).as_millis(),
                        ),
                    }),
                    Some(rtk_policy::AgentConsentPolicy {
                        own_org: Some(anchor.org),
                        operation_allow_list: rtk_policy::OperationRegistry::core()
                            .descriptors()
                            .map(|op| op.op_name.clone())
                            .collect(),
                        ..Default::default()
                    }),
                )
                .await
                .unwrap();
            synchronize(
                member.endpoint(),
                &broker_signer,
                &feeds,
                &directory.join("evidence.db"),
            )
            .await;
        }
        let space = members[0]
            .endpoint()
            .create_space(
                rtk_policy::TemplateDocument::builtin(template),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
            vec![std::fs::read(directory.join("tls.der")).unwrap().into()],
            zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
        )
        .unwrap();
        let broker = if let Some(watched) = &witnesses {
            let keys = rtk_broker::BrokerKeys::load(&directory, rtk_broker::KT_KEY_NAME).unwrap();
            let leases = rtk_broker::Leases::single(keys.broker_id());
            let config = rtk_broker::BrokerConfig::load(&directory.join("broker.toml")).unwrap();
            rtk_broker::BrokerBuilder::new(
                rtk_store::SqlitePrimaryStore::open(directory.join("primary.db")).unwrap(),
                rtk_store::SqliteJournalStore::open(directory.join("authority.db")).unwrap(),
                rtk_store::SqliteJournalStore::open(directory.join("evidence.db")).unwrap(),
                keys,
                leases,
                clock.clone(),
                rtk_net::tls::server_config(&tls, None, clock).unwrap(),
                ([127, 0, 0, 1], 0).into(),
                rtk_broker::operator_statement(&config.operator),
                Arc::new(rtk_broker::ProviderPush::new(None, None)),
                directory.clone(),
            )
            .trust(vec![anchor.clone()])
            .kt_origin(rtk_broker::KT_ORIGIN)
            .journal_witnessing(watched.clone())
            .start()
            .await
            .unwrap()
        } else {
            rtk_sdk::local_broker::listen(&directory, &tls, None, clock, ([127, 0, 0, 1], 0).into())
                .await
                .unwrap()
        };
        for member in &members {
            let identity = member.endpoint().identity().await.unwrap();
            broker
                .kt_append(
                    LookupIdentifier::Principal(member.principal()),
                    KtEntry {
                        principal: member.principal(),
                        devices: vec![identity.certificate.statement],
                        custodian_keys: vec![],
                        credentials: vec![identity.credential.statement.clone()],
                        controller_set: identity.credential.statement.controller_set,
                        attributes: vec![],
                    },
                    SystemClock.now(),
                )
                .await
                .unwrap();
        }
        if witnesses.is_some() {
            broker.checkpoint_journals().await.unwrap();
        }
        rtk_testkit::logged();
        let address = format!("wss://127.0.0.1:{}/v1/ws", broker.local_addr().port());
        for (index, (dir, member)) in dirs.iter().zip(&members).enumerate() {
            let mut provision = provision.clone();
            provision.endpoint = address.clone();
            std::fs::write(
                dir.path().join("remote-broker.rce"),
                rtk_codec::to_vec(&provision).unwrap(),
            )
            .unwrap();
            let source = if witnesses.is_some() {
                member.start_remote_broker(&address).await.unwrap();
                let source = member.kt_source().await.unwrap();
                static_kt::observe(member, &source).await;
                Some(source)
            } else {
                attach(member, &address).await
            };
            if live_log {
                let source = source.expect("the running broker's log");
                for (other, peer) in members.iter().enumerate() {
                    if acquainted(index, other) {
                        member
                            .endpoint()
                            .refresh_principal_kt(&source, peer.principal())
                            .await
                            .unwrap();
                    }
                }
            } else {
                // The broker's authority feeds cannot stand in for the
                // independent log and witnesses pinned by this team (§7.6).
                let proof = &facts[index].kt[0];
                let direct = (1..=2)
                    .map(|seed| (format!("daemon-witness-{seed}"), proof.checkpoint.clone()))
                    .collect();
                let status = member
                    .endpoint()
                    .monitor_transparency(
                        proof.checkpoint.clone(),
                        Vec::new(),
                        proof.lookup.clone(),
                        direct,
                    )
                    .await
                    .unwrap();
                assert_eq!(status.state, rtk_sdk::MonitorState::Fresh);
            }
        }
        let invitation = members[0]
            .endpoint()
            .invite(space, members[1].principal())
            .await
            .unwrap();
        let rtk_sdk::JoinDecision::Offer(offer) = members[1]
            .endpoint()
            .consider_invitation(invitation)
            .await
            .unwrap()
        else {
            panic!("test manifest allows admission")
        };
        let owner = members[0].endpoint();
        let pending = match owner.admit(*offer).await {
            Ok(pending) => pending,
            Err(error) => {
                for row in rtk_testkit::logged()
                    .iter()
                    .rev()
                    .filter(|row| {
                        row["step"] == "admission"
                            || row["level"] == "warn"
                            || row["level"] == "error"
                    })
                    .take(24)
                {
                    eprintln!("{row}");
                }
                panic!(
                    "first admission failed {error:?}, startup {:?}, authority {:?}",
                    owner.startup_state(),
                    owner.require_fresh_authority().await
                );
            }
        };
        members[0]
            .sequencer()
            .await
            .unwrap()
            .wait_accepted(pending.commit, WAIT)
            .await
            .expect("the daemon broker client must deliver a native membership commit");
        members[1]
            .endpoint()
            .accept_welcome(members[0].endpoint().welcome(pending).await.unwrap())
            .await
            .unwrap();
        until(async || {
            members[1]
                .endpoint()
                .create_space_locator(space)
                .await
                .is_ok()
        })
        .await;
        // With both witnesses present, a host-confidential team also
        // requires recent peer verification before content (§7.7). A
        // locator key can arrive before the signed comparison completes.
        for member in &members[..2] {
            let endpoint = member.endpoint();
            if endpoint.verified_within(space).await.unwrap().1 {
                endpoint.request_checkpoint(space).await.unwrap();
                until(async || !endpoint.verified_within(space).await.unwrap().1).await;
            }
        }
        Self {
            dirs,
            members,
            space,
            broker,
            address,
            working,
            recovery,
            devices,
            broker_signer,
            feeds,
            shared_keys,
            log: std::sync::Mutex::new(log),
        }
    }
    /// Show the devices that `runtime` knows of its own principal in the log every member pins, and
    /// give it the proof: nobody is introduced to a stranger with a device the log does not show.
    pub async fn list(&self, runtime: &EndpointRuntime) {
        let principal = runtime.principal();
        let mut facts = runtime.endpoint().identity_facts(principal).await.unwrap();
        let mut entry = runtime.endpoint().monitoring_inputs().await.unwrap().1;
        entry.devices = facts
            .chain
            .iter()
            .map(|entry| entry.certificate.statement.clone())
            .collect();
        {
            let mut log = self.log.lock().unwrap();
            log.append(
                LookupIdentifier::Principal(principal),
                entry,
                SystemClock.now(),
            )
            .unwrap();
            facts.kt.push(shown(&log, principal));
        }
        runtime.endpoint().record_principal(facts).await.unwrap();
    }
    pub async fn publish_card(&self) {
        let endpoint = self.members[0].endpoint();
        let client = self.members[0].sequencer().await.unwrap();
        let id = endpoint
            .publish_admission_receiver(self.space)
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        let id = endpoint.rotate_admission_key(self.space).await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        let base = endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .policy_generation;
        let (id, _) = endpoint
            .change_space_policy(
                self.space,
                base,
                rtk_sdk::space_management::PolicyChange {
                    discoverability: Some(rtk_types::Discoverability::Listed),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        endpoint
            .publish_managed_policy(&client, self.space)
            .await
            .unwrap();
    }
    pub async fn close(self) {
        drop(self.members);
        self.broker.shutdown().await;
    }
}

/// Prove the principal's entry at the current head signed by both witnesses.
fn shown(
    log: &TransparencyLog<MemoryStore>,
    principal: rtk_types::PrincipalId,
) -> rtk_sdk::KtProof {
    let now = SystemClock.now();
    let log_key =
        TransparencySigningKey::from_seed(rtk_broker::KT_KEY_NAME, NoteRole::Log, &[0x31; 32])
            .unwrap();
    let mut checkpoint = CheckpointNote::sign(log.head(), &log_key).unwrap();
    for seed in [1, 2] {
        let signer = TransparencySigningKey::from_seed(
            format!("daemon-witness-{seed}"),
            NoteRole::Witness,
            &[seed; 32],
        )
        .unwrap();
        let cosignature = Cosignature::sign(&signer, &checkpoint, now).unwrap();
        checkpoint = checkpoint
            .with_signature(cosignature.to_note_signature(&signer.public_key()))
            .unwrap();
    }
    let LookupResult::Found(lookup) = log.lookup(LookupIdentifier::Principal(principal)).unwrap()
    else {
        panic!("recorded identity")
    };
    rtk_sdk::KtProof {
        checkpoint,
        lookup: *lookup,
    }
}

/// Connect `runtime` to the fixture's broker at `address`. The witnesses that [`static_kt`] pins
/// answer nobody, so each round in which the daemon asks them takes the freshness of the log away.
/// It stops asking here, and reads what the broker says of the log once more.
pub async fn connect(runtime: &EndpointRuntime, address: &str) {
    attach(runtime, address).await;
}

async fn attach(runtime: &EndpointRuntime, address: &str) -> Option<rtk_sdk::KtSource> {
    // A bootstrap session can drop during initial space publication. Retry
    // attachment only, before the fixture hands a connected endpoint to the test.
    let started = std::time::Instant::now();
    loop {
        match runtime.start_remote_broker(address).await {
            Ok(()) => break,
            Err(error)
                if error.outcome() == rtk_types::Outcome::TargetUnavailable
                    && started.elapsed() < WAIT =>
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("connecting the fixture to its broker: {error}"),
        }
    }
    let source = runtime.kt_source().await;
    runtime.stop_monitoring().await;
    if let Err(error) = runtime.sequencer().await.unwrap().refresh_authority().await {
        eprintln!("authority refresh after connecting failed {error:?}");
    }
    source
}

pub async fn synchronize(
    endpoint: &rtk_sdk::Endpoint,
    broker: &SigningKey,
    feeds: &AuthorityFeeds,
    evidence_path: &Path,
) {
    // A native startup replay may already have installed real journal heads. Never replace
    // them with this fixture's pre-publication genesis snapshot (§4.6, §5.1).
    if endpoint.startup_state() == rtk_sdk::StartupState::Normal
        && endpoint.require_fresh_authority().await.is_ok()
    {
        return;
    }
    let state = endpoint.device_state().await.unwrap().statement;
    let challenge = endpoint.startup_challenge().await.unwrap();
    endpoint
        .synchronize_startup(
            Signed::sign(
                rtk_sdk::StartupEvidence {
                    device: state.device,
                    nonce: challenge.nonce,
                    generation: state.generation,
                    at: SystemClock.now(),
                    epochs: state
                        .epochs
                        .into_iter()
                        .map(|(space, epoch)| rtk_sdk::EpochObservation {
                            space,
                            epoch,
                            queued_handshakes: 0,
                        })
                        .collect(),
                },
                broker,
            )
            .unwrap(),
            vec![],
        )
        .await
        .unwrap();
    // The fixture's authority heads have not changed. Endorse them again after startup and
    // finish the same freshness/evidence gates a restored daemon must finish before admission.
    let mut feeds = feeds.clone();
    let now = SystemClock.now();
    if let Some((_, at)) = &mut feeds.revocation_head {
        *at = now;
    }
    if let Some((_, at)) = &mut feeds.burn_head {
        *at = now;
    }
    feeds.kt_at = Some(now);
    match endpoint
        .apply_feeds(Signed::sign(feeds, broker).unwrap())
        .await
    {
        Ok(()) => {}
        // The device read later heads from the broker before, and keeps them.
        Err(error) if error.outcome() == rtk_types::Outcome::PolicyInputStale => {}
        Err(error) => panic!("the fixture's heads: {error}"),
    }
    // Read the serving broker's actual journal, then pass its challenged, authenticated head
    // through the public replay API. These scenarios have no execution claims.
    use rtk_store::JournalStore;
    for space in endpoint.spaces().await.unwrap() {
        let journal = rtk_store::SqliteJournalStore::open(evidence_path).unwrap();
        let scope = rtk_proto::Scope::Space(space);
        let head = journal.head(scope).await.unwrap();
        let nonce = endpoint.begin_evidence_replay(space).await.unwrap();
        let mut after: u64 = 0;
        loop {
            let entries = journal
                .read_from(scope, after.saturating_add(1), 128)
                .await
                .unwrap();
            let cursor = endpoint.replay_evidence(space, entries).await.unwrap();
            if cursor.position == head.position {
                break;
            }
            assert!(cursor.position > after, "complete broker evidence replay");
            after = cursor.position;
        }
        endpoint
            .finish_evidence_replay(
                Signed::sign(
                    rtk_sdk::EvidenceHead {
                        gaps: Default::default(),
                        space,
                        nonce,
                        head,
                        at: SystemClock.now(),
                        claims: Default::default(),
                    },
                    broker,
                )
                .unwrap(),
                None,
            )
            .await
            .unwrap();
    }
    endpoint.complete_resync().await.unwrap();
    endpoint.require_fresh_authority().await.unwrap();
}
