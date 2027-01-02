//! A bridge's custodian, beside the bridge and never inside it: a real custodian behind its own
//! authenticated use socket, reaching only the provider it is provisioned for.
//!
//! It declares SC-2, the class a custodian under its own service identity has (PRD §17.5): every
//! platform credential is an S2 use, which a user install's custodian refuses. How an install
//! earns that class is proven where it is built (`rtkd-core` tests/processes.rs); here it is
//! given, and the credential path starts from the policy record an import leaves with the
//! endpoint.
use rtk_bridges::transport::SocketGate;
use rtk_crypto::{FileKeyStore, KeyStore, OsRng, X25519Secret, rand_core::RngCore};
use rtk_custodian::{
    CellBackend, ConformanceInput, Custodian, CustodianConfig, NetworkConfig, PolicyBundle,
    StoreConfig,
    protocol::{CreatorContext, GrantFacts, IngestAnswer, ValueSource},
};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, CustodianRecipient,
    IngestOrigin, IngestRequest, Proposal, SecretEnvelope, SecretPayload, Signed,
};
use rtk_secrets::{
    budget::{BudgetMode, BudgetPolicy, Rate},
    custody::{CapabilityEvidence, Conformance},
    ledger::Charge,
    policy::{
        Acknowledgments, Destination, ParameterRule, PolicyCredential, Recipient, Reveal,
        UseClause, UseForm, UsePolicy,
    },
};
use rtk_types::{
    CustodianClass, DurationMs, EffectClass, Generation, LineageId, MraClass, SecretHandleId,
    SecretKind, SpaceId, UseClass,
};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use zeroize::Zeroizing;

/// The routing a credential's creator fixes for one use of it (PRD §7.11).
#[derive(Clone)]
pub struct Use {
    pub operation: &'static str,
    pub platform: &'static str,
    pub account: String,
    pub gateway: String,
    pub gateway_pin: [u8; 32],
    pub origin: String,
    pub pin: [u8; 32],
}

pub struct Custody {
    pub custodian: Custodian,
    socket: std::path::PathBuf,
    token: Arc<rtk_ipc::ClientToken>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<rtk_custodian::Result<()>>,
    _dir: tempfile::TempDir,
}
impl Custody {
    #[allow(dead_code)]
    pub fn matrix_records(&self) -> i64 {
        rusqlite::Connection::open_with_flags(
            self._dir.path().join("custodian.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
        .query_row("SELECT count(*) FROM matrix_device", [], |row| row.get(0))
        .unwrap()
    }

    /// A custodian that may reach exactly `origins`, all on this host, under `ca`.
    pub async fn start(ca: &rtk_testkit::TestCa, origins: &[String]) -> Self {
        Self::claiming(CustodianClass::Sc2, ca, origins).await
    }
    /// The same, declaring `class`.
    pub async fn claiming(
        class: CustodianClass,
        ca: &rtk_testkit::TestCa,
        origins: &[String],
    ) -> Self {
        Self::with_cells(class, ca, origins, CellBackend::Unavailable).await
    }
    /// The same, running veiled uses in `cells`.
    pub async fn with_cells(
        class: CustodianClass,
        ca: &rtk_testkit::TestCa,
        origins: &[String],
        cells: CellBackend,
    ) -> Self {
        let dir = rtk_testkit::private_tempdir().unwrap();
        let clock: Arc<dyn rtk_env::Clock> = Arc::new(rtk_env::SystemClock);
        let mut policy = rtk_net::NetworkPolicy::default();
        for origin in origins {
            let destination = rtk_net::Destination::parse(origin).unwrap();
            policy
                .allowed_ports
                .insert((destination.protocol(), destination.port()));
            policy
                .internal_destinations
                .push(rtk_net::InternalDestination {
                    origin: destination.origin().clone(),
                    addresses: ["127.0.0.1".parse().unwrap()].into(),
                });
        }
        let custodian = Custodian::open(CustodianConfig {
            deployment_keys: None,
            verifier: None,
            store: StoreConfig::Sqlite(dir.path().join("custodian.db")),
            key_store: Arc::new(rtk_crypto::MemoryKeyStore::new()),
            clock: clock.clone(),
            network: Some(NetworkConfig {
                policy,
                dns: Arc::new(Loopback),
                roots: rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
                clock: clock.clone(),
            }),
            compute: Arc::new(
                rtk_crypto::ComputePool::new(1.try_into().unwrap(), 256.try_into().unwrap())
                    .unwrap(),
            ),
            conformance: ConformanceInput {
                issued_at: clock.now(),
                facts: Conformance {
                    claimed: class,
                    signed_build_statement: true,
                    kt_digest_bound: true,
                    every_construction_listed: true,
                    reproducible_harness_pass: true,
                    pinned_vendor_attestation: false,
                    key_build_binding: false,
                    attested_until: None,
                },
                build_digest: [7; 32],
                constructions: vec![if class == CustodianClass::Sc1 {
                    rtkd_core::custody::REMOTE.into()
                } else {
                    "linux-system: separate custodian service user".into()
                }],
            },
            cells,
            rng: Box::new(OsRng),
            bounds: Default::default(),
            // A platform credential's adapter is listed as reviewed, so its class is MRA-3. A
            // shipped custodian lists no review: its creator accepts each use as
            // reveal-equivalent instead, as the webhook secrets here do.
            designations: Default::default(),
            reviewed_adapters: ["bridge-platform"]
                .map(rtk_custodian::adapter::review_identity)
                .into(),
        })
        .await
        .unwrap();
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = Arc::new(tokens.mint(&mut OsRng).unwrap());
        let socket = dir.path().join("ipc/use.sock");
        let uid = rtk_ipc::current_user_id();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(rtk_custodian::serve::serve(
            custodian.clone(),
            rtk_custodian::serve::ServeConfig {
                ingest_socket: dir.path().join("ipc/ingest.sock"),
                use_socket: socket.clone(),
                ingest_uid: uid,
                ingest_tokens: rtk_ipc::TokenRegistry::new(),
                gate_uid: uid,
                gate_tokens: tokens,
                creators: Default::default(),
            },
            async {
                let _ = stopped.await;
            },
        ));
        while rtk_ipc::connect_local(&socket, &token).await.is_err() {
            assert!(!task.is_finished(), "the custodian serves its use socket");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Self {
            custodian,
            socket,
            token,
            stop: Some(stop),
            task,
            _dir: dir,
        }
    }
    /// The custodian as a daemon reaches a remote one (PRD §17.5), whose KT entry carries its
    /// statement: `elsewhere`, for which this process stands in, or on the daemon's own machine.
    #[cfg(all(feature = "test-support", feature = "remote-custodian"))]
    #[allow(dead_code)]
    pub async fn remote(
        &self,
        files: &Path,
        elsewhere: bool,
    ) -> rtkd_core::custody::RemoteCustodian {
        use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
        let ca = rtk_testkit::TestCa::new();
        let (server, client) = (ca.issue_localhost(), ca.issue_client("rtkd.test"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // It serves until the test's runtime ends.
        tokio::spawn(rtk_custodian::remote::serve_remote(
            self.custodian.clone(),
            listener,
            TlsIdentity::from_pkcs8(
                server.chain(),
                Zeroizing::new(server.key_der().secret_der().to_vec()),
            )
            .unwrap(),
            TrustRoots::Private(vec![ca.cert_der()]),
            vec![SpkiPin::from_certificate(&client.chain()[0]).unwrap()],
            move |name| {
                if elsewhere {
                    rtk_identity::HostMark::new(name, Some(b"another"), Some(b"another"))
                } else {
                    rtkd_core::second_device::host_mark(name)
                }
            },
            std::future::pending::<()>(),
        ));
        let file = |name: &str, bytes: &[u8]| {
            let path = files.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
        let identity = self.custodian.identity();
        let config = rtkd_core::config::RemoteCustodian {
            endpoint: format!("https://127.0.0.1:{port}"),
            addresses: vec!["127.0.0.1".parse().unwrap()],
            ca: file("custodian-ca.der", ca.cert_der().as_ref()),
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
            client_certificate: file("custodian-client.der", client.chain()[0].as_ref()),
            client_key: file("custodian-client.key", client.key_der().secret_der()),
        };
        let remote = rtkd_core::custody::RemoteCustodian::connect(&config)
            .await
            .unwrap();
        remote.assume_published();
        remote
    }
    /// What the bridge process holds of it: an authenticated socket.
    pub fn gate(&self) -> SocketGate {
        SocketGate::new(self.socket.clone(), self.token.clone())
    }

    /// `value` held here for `owner`, usable only as `uses` say, with the value-free policy
    /// record its import leaves in the endpoint's state.
    pub async fn credential(
        &self,
        state: &Path,
        owner: &super::sdk::Member,
        space: SpaceId,
        value: &[u8],
        uses: &[Use],
    ) -> SecretHandleId {
        let clauses = uses.iter().map(clause).collect();
        self.secret(state, owner, space, SecretKind::Token, value, clauses)
            .await
    }
    /// A secret of `kind` under `clauses`, imported the same way.
    pub async fn secret(
        &self,
        state: &Path,
        owner: &super::sdk::Member,
        space: SpaceId,
        kind: SecretKind,
        value: &[u8],
        clauses: Vec<UseClause>,
    ) -> SecretHandleId {
        let budget = BudgetPolicy {
            carry: None,
            grown: None,
            mode: BudgetMode::None,
            count: None,
            slices: vec![],
        };
        self.budgeted(state, owner, space, kind, value, clauses, budget)
            .await
    }
    /// The same, of which `budget` allows so many uses.
    #[allow(clippy::too_many_arguments)]
    pub async fn budgeted(
        &self,
        state: &Path,
        owner: &super::sdk::Member,
        space: SpaceId,
        kind: SecretKind,
        value: &[u8],
        clauses: Vec<UseClause>,
        budget: BudgetPolicy,
    ) -> SecretHandleId {
        let now = rtk_env::Clock::now(&rtk_env::SystemClock);
        if self.custodian.statement().unwrap().statement.claimed == CustodianClass::Sc1 {
            self.custodian
                .pin_feed(owner.endpoint.secret_sequencer_key())
                .unwrap();
        }
        let identity = self.custodian.identity();
        let random = || {
            let mut bytes = [0u8; 16];
            OsRng.fill_bytes(&mut bytes);
            bytes
        };
        let nonce: [u8; 32] = rtk_crypto::sha256(&random());
        let policy = UsePolicy {
            // A handle holds its creator, as the statement signed below says it does.
            handle: rtk_proto::secret_handle_id(owner.principal, &nonce).unwrap(),
            lineage: LineageId::from_bytes(random()),
            creator: owner.principal,
            generation: Generation(1),
            evidence: CapabilityEvidence {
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
                device: None,
                principal: owner.principal,
                agent: owner
                    .endpoint
                    .identity()
                    .await
                    .unwrap()
                    .credential
                    .statement
                    .kind
                    == rtk_proto::PrincipalKind::Agent,
                custodian: identity.custodian_key.into(),
            }],
            uses: clauses,
            relay: None,
            depth: 0,
            budget,
            expires: now.saturating_add(DurationMs::from_hours(12)),
            reveal: Reveal::Never,
            acknowledgments: Acknowledgments {
                reviewed_not_tested: true,
                reveal_equivalent: true,
                ..Default::default()
            },
            high_value: false,
            require_charged: false,
            require_attested: false,
            q_l: None,
            carry_key: None,
            leak_holders: None,
            revocation_freshness: rtk_types::defaults::REVOCATION_FEED_FRESHNESS,
        };
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        let issuer = rtk_policy::CapabilityIssuer::from_bytes(&seed);
        let creator = CreatorContext {
            principal: owner.principal,
            root: issuer.root().unwrap(),
            source: ValueSource::Stdin,
            unconfined_same_user_agent: false,
        };
        let recipients = vec![CustodianRecipient {
            principal: owner.principal,
            device: owner.device,
            custodian_key: identity.custodian_key,
        }];
        let holder = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Session);
        let token = PolicyCredential::mint(
            policy.clone(),
            &issuer,
            holder.verifying_key().to_bytes(),
            now,
            now.saturating_add(DurationMs::from_mins(50)),
            &mut OsRng,
        )
        .unwrap()
        .token()
        .to_bytes();
        let answer = self
            .custodian
            .put(
                &creator,
                IngestRequest {
                    space,
                    display_name: "platform credential".into(),
                    kind,
                    origin: IngestOrigin::Import,
                    declared_entropy_bits: Some(128),
                    policy: PolicyBundle {
                        pair: None,
                        policy: policy.clone(),
                        root: None,
                        relays: vec![],
                        token,
                        grant: None,
                        activation: None,
                        grants: Vec::new(),
                    }
                    .encode()
                    .unwrap(),
                    recipients: recipients.clone(),
                    value_len: value.len() as u64,
                },
                Zeroizing::new(value.to_vec()),
            )
            .await;
        assert!(
            matches!(answer, IngestAnswer::PendingActivation { .. }),
            "{answer:?}"
        );
        let device = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Device);
        let grants = pass_through(&policy);
        let signed: Vec<_> = grants.iter().map(|facts| facts.grant.clone()).collect();
        let confirmation = Signed::sign(
            CeremonyConfirmation {
                proposal: rtk_types::ProposalId::from_bytes(random()),
                class: CeremonyClass::HumanApproval,
                decision: CeremonyDecision::Confirm,
                rendered: rtk_custodian::ingest::activation_grant_digest(&policy, &signed),
                channel: CeremonyChannel::SeparateDevice,
                device: rtk_types::DeviceId::from_bytes([3; 16]),
                confirmed_at: now,
            },
            &device,
        )
        .unwrap();
        let payload = match self
            .custodian
            .activate(
                &creator,
                policy.handle,
                &confirmation,
                &device.verifying_key(),
                &signed,
            )
            .await
        {
            IngestAnswer::Sealed { payload, .. } => payload,
            other => panic!("activation: {other:?}"),
        };
        let statement = owner
            .endpoint
            .sign_secret_authority(
                nonce,
                policy.generation,
                space,
                IngestOrigin::Import,
                *creator.root.as_bytes(),
            )
            .await
            .unwrap();
        record(
            state,
            space,
            creator,
            &policy,
            &seed,
            payload,
            confirmation,
            grants,
            recipients,
            statement,
        );
        policy.handle
    }
    pub async fn close(mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

fn clause(wanted: &Use) -> UseClause {
    let fixed = |value: &str| ParameterRule::Enumeration([value.to_owned()].into());
    let effect = if matches!(wanted.operation, "send" | "upload" | "notify") {
        EffectClass::E3
    } else {
        EffectClass::E1
    };
    UseClause {
        name: format!("bound:bridge-platform:{}", wanted.operation),
        form: UseForm::Bound {
            adapter: "bridge-platform".into(),
            operation: wanted.operation.into(),
            domain: "bridge-platform".into(),
        },
        destination: Destination::Origin {
            origin: wanted.origin.clone(),
            identity_pin: wanted.pin,
        },
        class: UseClass::Mediated(MraClass::Mra3),
        parameters: BTreeMap::from([
            ("platform".into(), fixed(wanted.platform)),
            ("account".into(), fixed(&wanted.account)),
            ("gateway".into(), fixed(&wanted.gateway)),
            (
                "gateway_pin".into(),
                fixed(&data_encoding::HEXLOWER.encode(&wanted.gateway_pin)),
            ),
            (
                "content_sha256".into(),
                ParameterRule::Text { max_bytes: 64 },
            ),
        ]),
        effect,
        charged: false,
        response_alphabet: Charge::bits(1).unwrap(),
        rate: Some(Rate {
            count: 10_000,
            per: DurationMs::from_mins(1),
        }),
        twin: None,
    }
}

/// The grant a confirming device's controller signs for each use its policy calls
/// reveal-equivalent (PRD §7.11 D4), as the daemon records it with the activation.
fn pass_through(policy: &UsePolicy) -> Vec<GrantFacts> {
    let controller = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Controller);
    policy
        .uses
        .iter()
        .filter(|clause| clause.class == UseClass::Mediated(MraClass::Mra4))
        .map(|clause| GrantFacts {
            grant: rtk_secrets::policy::SignedGrant::sign(
                rtk_secrets::policy::ControllerGrant {
                    kind: rtk_secrets::policy::ControllerGrantKind::PassThrough,
                    creator: policy.creator,
                    handle: policy.handle,
                    generation: policy.generation,
                    recipient: policy.creator,
                    destination: clause.destination.clone(),
                    use_name: clause.name.clone(),
                    expires: policy.expires,
                    acknowledgment: "acknowledged: reveal-equivalent".into(),
                },
                &controller,
            )
            .unwrap(),
            key: Some(controller.verifying_key()),
            passkey: None,
            human: true,
            separation: rtk_types::ControllerSeparation::Cc1,
            user_verified: true,
            ceremony_completed: true,
        })
        .collect()
}

/// The creator authority `secret.put` leaves in the endpoint's state (`secret_state`): the policy,
/// its issuer's seed wrapped to a key of the endpoint's, and the sealed payload.
#[allow(clippy::too_many_arguments)]
fn record(
    state: &Path,
    space: SpaceId,
    creator: CreatorContext,
    policy: &UsePolicy,
    seed: &[u8; 32],
    payload: SecretPayload,
    confirmation: Signed<CeremonyConfirmation>,
    grants: Vec<GrantFacts>,
    recipients: Vec<CustodianRecipient>,
    statement: Signed<rtk_proto::SecretAuthority>,
) {
    #[derive(Default, serde::Serialize)]
    struct Disclosure {
        reveal: Option<Proposal>,
        revealed: Option<SecretEnvelope>,
        pending_ledger: Option<Signed<rtk_custodian::UseLedgerEntry>>,
        revealed_at: Option<rtk_types::Seq>,
    }
    #[derive(serde::Serialize)]
    struct Record<'a> {
        space: SpaceId,
        creator: CreatorContext,
        policy: &'a UsePolicy,
        issuer: rtk_crypto::HpkeEnvelope,
        proposal: Proposal,
        payload: Option<SecretPayload>,
        activation: Option<Signed<CeremonyConfirmation>>,
        grants: Vec<GrantFacts>,
        disclosure: Disclosure,
        // A record is read only as it is written: with every field the first release had, the empty
        // ones too, and without an empty one that is newer.
        signers: Vec<()>,
        recipients: Vec<CustodianRecipient>,
        authority: Option<Signed<rtk_proto::SecretAuthority>>,
        replaces: Option<()>,
        replaced: bool,
        outbox: Option<()>,
        held: bool,
    }
    const WRAP: &str = "rtkd.secret-policy-wrap";
    let authority = state.join("secret-authority");
    rtk_ipc::ensure_secure_socket_dir(&authority).unwrap();
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&authority.join("machine.key")).unwrap();
    let file = authority.join("keys.rce");
    let keys = if file.exists() {
        FileKeyStore::open(&file, rtk_crypto::Unlock::MachineKey(&key), &machine)
    } else {
        FileKeyStore::create(
            &file,
            rtk_crypto::Unlock::MachineKey(&key),
            Default::default(),
            &machine,
        )
    }
    .unwrap();
    let wrap = keys.agreement_key(WRAP).unwrap().unwrap_or_else(|| {
        let key = X25519Secret::generate(&mut OsRng);
        keys.put_agreement_key(WRAP, &key).unwrap();
        key
    });
    let record = Record {
        space,
        proposal: Proposal {
            id: confirmation.statement.proposal,
            class: CeremonyClass::HumanApproval,
            principal: creator.principal,
            decision: rtk_codec::to_vec(policy).unwrap(),
            created_at: confirmation.statement.confirmed_at,
            expiry: policy.expires,
        },
        creator,
        issuer: rtk_crypto::hpke_seal(
            &wrap.public_key(),
            b"ratatoskr.daemon.secret-policy-issuer",
            policy.handle.as_bytes(),
            seed,
        )
        .unwrap(),
        policy,
        payload: Some(payload),
        activation: Some(confirmation),
        grants,
        disclosure: Disclosure::default(),
        signers: Vec::new(),
        recipients,
        authority: Some(statement),
        replaces: None,
        replaced: false,
        outbox: None,
        // The custodian activated it above and takes it in at its first use.
        held: false,
    };
    let directory = state.join("secret-policies");
    rtk_ipc::ensure_secure_socket_dir(&directory).unwrap();
    std::fs::write(
        directory.join(format!("{}.rce", policy.handle.to_bare_string())),
        rtk_codec::to_vec(&record).unwrap(),
    )
    .unwrap();
}

struct Loopback;
impl rtk_net::Dns for Loopback {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(vec!["127.0.0.1".parse().unwrap()]) })
    }
}
