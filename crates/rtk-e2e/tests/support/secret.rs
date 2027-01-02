//! SEC-7.11-RTK-RUN: real importer, separate enrolled confirmer, sidecar, pinned API and stores.
use crate::common::{Backend, Env, Stores, write_config_for};
use crate::support::{Daemon, Process, WAIT, completed};
use rtk_api::{dto::*, ops};
use rtk_testkit::{
    canary::{Canary, CanaryScanner},
    credential_api::CredentialApi,
};
use rtk_types::*;
use rtkd_core::endpoint::EnrollAs;
use std::{io::Write, time::Duration};
#[path = "second_device.rs"]
pub mod second_device;
use second_device::SecondDevice;

/// Signing keys the fixture keeps to play forged or misdirected ceremony inputs.
pub struct Keys {
    pub importing_device: rtk_crypto::SigningKey,
    pub confirming_device: rtk_crypto::SigningKey,
    pub controller: rtk_crypto::SigningKey,
    pub recovery_controller: rtk_crypto::SigningKey,
}

/// The identity a daemon's first start makes in `state`.
async fn enrolled(state: &std::path::Path, who: &EnrollAs) -> rtkd_core::endpoint::PublicBootstrap {
    let runtime = rtkd_core::endpoint::EndpointRuntime::open_as(state, who)
        .await
        .unwrap();
    let identity = runtime.endpoint().identity().await.unwrap();
    let anchor = runtime.broker_anchor().await.unwrap();
    rtkd_core::endpoint::PublicBootstrap { identity, anchor }
}

pub struct Fixture {
    pub daemon: Daemon,
    pub second: tempfile::TempDir,
    pub env: Env,
    pub broker: Option<Process>,
    pub api: CredentialApi,
    pub other: CredentialApi,
    pub up: UpResult,
    pub binary: std::path::PathBuf,
    pub keys: Keys,
    /// The importing (daemon) device and the separately enrolled confirming device.
    pub importing: DeviceId,
    pub confirming: DeviceId,
    /// The confirming device, on its own machine; its state is in `second`.
    pub phone: SecondDevice,
    /// The remote broker the daemon connects to with `up`.
    pub remote: String,
}
impl Fixture {
    pub async fn new(backend: Backend, canary: &Canary) -> Self {
        Self::with_failpoints(backend, canary, None).await
    }
    /// A fixture whose daemon serves a person, whose computers join no space unasked.
    #[allow(dead_code)] // Only the programs about a second computer need it.
    pub async fn of_person(backend: Backend, canary: &Canary) -> Self {
        let canaries = [std::slice::from_ref(canary)];
        let env = Self::env(backend).await;
        let mut fleet =
            Self::fleet_of(&EnrollAs::Person, env, &canaries, None, &[], None, None).await;
        fleet.pop().unwrap()
    }
    async fn env(backend: Backend) -> Env {
        Env::new(backend).await.expect("PostgreSQL is required")
    }
    /// The computers of several people on one broker, which `configure` finishes the configuration
    /// of. It also serves `env.org`, whose identities a test plays itself.
    #[allow(dead_code)] // Only the canonical scenario needs it.
    pub async fn people(
        env: Env,
        canaries: &[&[Canary]],
        features: &[&'static str],
        configure: &(dyn Fn(&std::path::Path) + Sync),
    ) -> Vec<Self> {
        let who = EnrollAs::Person;
        Self::fleet_of(&who, env, canaries, None, features, None, Some(configure)).await
    }
    /// A fixture whose daemon runs with failpoints until its first restart.
    pub async fn with_failpoints(
        backend: Backend,
        canary: &Canary,
        failpoints: Option<&str>,
    ) -> Self {
        Self::launch(backend, canary, failpoints, &[]).await
    }
    /// A fixture whose daemon is built with these additional features, such as an adapter.
    pub async fn with_features(
        backend: Backend,
        canary: &Canary,
        features: &[&'static str],
    ) -> Self {
        Self::launch(backend, canary, None, features).await
    }
    async fn launch(
        backend: Backend,
        canary: &Canary,
        failpoints: Option<&str>,
        features: &[&'static str],
    ) -> Self {
        Self::fleet(
            backend,
            &[std::slice::from_ref(canary)],
            failpoints,
            features,
        )
        .await
        .pop()
        .unwrap()
    }

    /// Independent daemon installations connected to the same broker (§15.3 W8).
    /// The first installation owns that process and is stopped last.
    pub async fn fleet(
        backend: Backend,
        canaries: &[&[Canary]],
        failpoints: Option<&str>,
        features: &[&'static str],
    ) -> Vec<Self> {
        Self::fleet_of(
            &EnrollAs::Agent,
            Self::env(backend).await,
            canaries,
            failpoints,
            features,
            None,
            None,
        )
        .await
    }
    #[allow(dead_code)] // Only the V deployment journey provisions custody before enrollment.
    pub async fn with_verifiers(state: tempfile::TempDir, canary: &Canary) -> Self {
        Self::fleet_of(
            &EnrollAs::Agent,
            Self::env(Backend::Sqlite).await,
            &[std::slice::from_ref(canary)],
            None,
            &[],
            Some(state),
            None,
        )
        .await
        .pop()
        .unwrap()
    }
    async fn fleet_of(
        who: &EnrollAs,
        env: Env,
        canaries: &[&[Canary]],
        failpoints: Option<&str>,
        features: &[&'static str],
        mut first: Option<tempfile::TempDir>,
        configure: Option<&(dyn Fn(&std::path::Path) + Sync)>,
    ) -> Vec<Self> {
        let backend = env.backend;
        let broker_state = env.path(if configure.is_some() {
            "provisioned-broker"
        } else {
            "secret-broker"
        });
        std::fs::create_dir_all(&broker_state).unwrap();
        let mut endpoints = Vec::new();
        let mut anchors = Vec::new();
        // Provision independent identities in order, with bounded concurrent
        // key-store work. Each pair still owns separate state directories.
        use futures::StreamExt;
        let mut enrollments = futures::stream::iter(0..canaries.len())
            .map(|index| {
                let who = who.clone();
                let state = first.take().unwrap_or_else(|| tempfile::tempdir().unwrap());
                tokio::spawn(async move {
                    let bootstrap = enrolled(state.path(), &who).await;
                    let key = second_device::device_key(state.path());
                    (index, state, bootstrap, key)
                })
            })
            .buffered(4);
        while let Some(enrolled) = enrollments.next().await {
            let (index, state, bootstrap, key) = enrolled.unwrap();
            let entry = rtk_kt::KtEntry {
                principal: bootstrap.identity.credential.statement.principal_id,
                devices: vec![bootstrap.identity.certificate.statement.clone()],
                custodian_keys: Vec::new(),
                credentials: vec![bootstrap.identity.credential.statement.clone()],
                controller_set: bootstrap
                    .identity
                    .credential
                    .statement
                    .controller_set
                    .clone(),
                attributes: Vec::new(),
            };
            std::fs::write(
                broker_state.join(format!("kt-bootstrap-{index}.rce")),
                rtk_codec::to_vec(&entry).unwrap(),
            )
            .unwrap();
            anchors.push(bootstrap.anchor);
            endpoints.push((state, key));
        }
        let broker_key = rtk_broker::BrokerKeys::load_or_create(&broker_state, "rtk.broker.kt")
            .unwrap()
            .verifying_key();
        let mut served: Vec<_> = anchors.iter().collect();
        if configure.is_some() {
            served.push(&env.org.anchor);
        }
        let config = write_config_for(&env, &broker_state, &Stores::main(&env), &served, "");
        if let Some(configure) = configure {
            configure(&config);
        }
        // As `rtkd server` writes it. Without it nobody dates the log that is pinned below, and no
        // device counts as being in it.
        let text = std::fs::read_to_string(&config).unwrap();
        let own = text.replacen("[state]\n", "[state]\nmember_operated_log = true\n", 1);
        assert!(own.contains("member_operated_log"));
        std::fs::write(&config, own).unwrap();
        let (broker, address, mode) =
            Process::broker(&config, &env.path("captures"), None, false).await;
        assert_eq!(mode, "Serving");
        let mut features = features.to_vec();
        features.push("postgres");
        let binary = tokio::task::spawn_blocking(move || {
            rtk_testkit::bin_path_with_features("rtkd", "rtkd", &features)
        })
        .await
        .unwrap();
        let ca = env.ca.cert_der().to_vec();
        let log = rtk_codec::to_vec(&rtk_sdk::local_broker::kt_trust(&broker_state).unwrap());
        let log = log.unwrap();
        let mut owner = Some((env, broker));
        let mut ready = Vec::new();
        for ((canary, anchor), (state, importing_device)) in
            canaries.iter().zip(anchors).zip(endpoints)
        {
            let (env, broker) = match owner.take() {
                Some((env, broker)) => (env, Some(broker)),
                None => (Env::new(backend).await.unwrap(), None),
            };
            let (canary, more) = canary.split_first().unwrap();
            let api = CredentialApi::with_bearers(
                &env.ca,
                canary.value(),
                &more.iter().map(Canary::value).collect::<Vec<_>>(),
            )
            .await;
            let other = CredentialApi::start(&env.ca, canary.value()).await;
            let remote = rtkd_core::endpoint::RemoteBrokerProvision {
                server_rotations: Vec::new(),
                endpoint: format!("wss://{address}/v1/ws"),
                ca: ca.clone(),
                broker: broker_key,
                anchor,
                addresses: vec![address.ip()],
                behind_proxy: false,
            };
            std::fs::write(
                state.path().join("remote-broker.rce"),
                rtk_codec::to_vec(&remote).unwrap(),
            )
            .unwrap();
            // `rtk connect` pins the broker's log with the broker. Without it the daemon believes only
            // its own broker's log, and nobody is introduced to it.
            std::fs::write(state.path().join("kt-trust.rce"), &log).unwrap();
            let postgres = if let Some(pg) = &env.pg {
                let db = pg.cluster.create_database().await;
                Some(rtkd_core::custody::CustodianDatabase {
                    connection: pg.conninfo(&db),
                    ca: Some(pg.root.clone()),
                    client: None,
                })
            } else {
                None
            };
            let network = rtkd_core::custody::NetworkProvision {
                ca: env.ca.cert_der().to_vec(),
                destinations: vec![rtkd_core::custody::PinnedDestination {
                    origin: api.origin(),
                    addresses: vec!["127.0.0.1".parse().unwrap()],
                    spki: api.spki(),
                }],
                postgres,
                bounds: Default::default(),
                ports: Vec::new(),
            };
            std::fs::write(
                state.path().join("custodian-network.rce"),
                rtk_codec::to_vec(&network).unwrap(),
            )
            .unwrap();
            let daemon =
                Daemon::resume_binary_with_failpoints(state, binary.clone(), failpoints).await;
            let up = completed(
                daemon
                    .call::<ops::Up>(&UpRequest {
                        broker: Some(remote.endpoint.clone()),
                        display_name: None,
                    })
                    .await,
            );
            // The person's own device, on another machine, takes the controllers over.
            let second = tempfile::tempdir().unwrap();
            let phone = SecondDevice::new(&second.path().join("device"), None);
            let step = async |arguments: Vec<String>| {
                let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
                let (_, reply) = daemon.cli(&arguments, None).await;
                assert_eq!(reply["reply"]["status"], "completed", "{reply}");
                reply["reply"]["result"].clone()
            };
            let invitation = step(vec!["enroll".into(), "--add-device".into()]).await;
            let admitted = step(phone.join(&binary, &invitation).to_vec()).await;
            phone.finish(&binary, &admitted);
            let [confirming_device, controller, recovery_controller] = phone.keys();
            let keys = Keys {
                importing_device,
                confirming_device,
                controller,
                recovery_controller,
            };
            let importing = up.device;
            let confirming = rtk_codec::from_slice::<rtkd_core::endpoint::PublicBootstrap>(
                &std::fs::read(phone.state.join("endpoint-bootstrap.rce")).unwrap(),
            )
            .unwrap()
            .identity
            .certificate
            .statement
            .device;
            ready.push(Self {
                daemon,
                second,
                phone,
                env,
                broker,
                api,
                other,
                up,
                binary: binary.clone(),
                keys,
                importing,
                confirming,
                remote: remote.endpoint,
            });
        }
        ready
    }
    /// Raise the controller set's use threshold to two keys (§12.9): a `controller:change`
    /// signed by both keys of the set, which meets its change threshold.
    pub async fn require_two_controllers(&self) {
        let now = rtk_env::Clock::now(&rtk_env::SystemClock);
        let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal: self.up.principal,
                body: rtk_proto::ControllerStatementBody::ControllerChange {
                    // Each of its two keys was replaced once.
                    base_version: 3,
                    change: rtk_proto::ControllerSetChange::SetThresholds {
                        use_threshold: 2,
                        change_threshold: 2,
                    },
                    proposed_at: now,
                },
                signed_at: now,
            },
            &[&self.keys.controller, &self.keys.recovery_controller],
        )
        .unwrap();
        let reply = self
            .daemon
            .call::<ops::ControllerChange>(&ControllerStatementRequest {
                statement: Rce::new(&signed).unwrap(),
            })
            .await
            .reply;
        assert!(
            matches!(
                reply,
                Reply::Completed { .. }
                    | Reply::Reported {
                        outcome: Outcome::DurablyQueued,
                        ..
                    }
            ),
            "controller change: {reply:?}"
        );
        tokio::time::timeout(WAIT, async {
            loop {
                let view = completed(
                    self.daemon
                        .call::<ops::ControllerGet>(&PrincipalRequest {
                            principal: self.up.principal,
                        })
                        .await,
                );
                if view.controller_set.decode().unwrap().use_threshold() == 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the two-key use threshold is in force");
    }
    /// Restart the daemon, with failpoints until its next restart, and reconnect it.
    pub async fn restart(&mut self, failpoints: Option<&str>) {
        match failpoints {
            Some(spec) => self.daemon.restart_with_failpoints(spec).await,
            None => self.daemon.restart().await,
        }
        let response = self
            .daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(self.remote.clone()),
                display_name: None,
            })
            .await;
        if !matches!(response.reply, Reply::Completed { .. }) {
            panic!(
                "restart Up: {:?}; daemon diagnostics: {}",
                response.reply,
                String::from_utf8_lossy(&self.daemon.process.as_ref().unwrap().stderr())
            );
        }
        let up = completed(response);
        assert_eq!(up.principal, self.up.principal);
    }
    /// Stop the daemon and open its endpoint in this process, attached to the broker as the
    /// daemon would be, for a change the local API does not offer.
    pub async fn offline(
        &mut self,
    ) -> (
        rtkd_core::endpoint::EndpointRuntime,
        std::sync::Arc<rtk_sdk::BrokerClient>,
    ) {
        drop(self.daemon.process.take());
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(self.daemon.state.path())
            .await
            .unwrap();
        runtime.start_remote_broker(&self.remote).await.unwrap();
        let client = runtime.sequencer().await.unwrap();
        (runtime, client)
    }
    /// Register the endpoint's state with the broker after an offline change, as the daemon
    /// does after each attachment, so the restarted daemon resumes without a safe rejoin; then
    /// start the daemon again.
    pub async fn online(
        &mut self,
        runtime: rtkd_core::endpoint::EndpointRuntime,
        client: std::sync::Arc<rtk_sdk::BrokerClient>,
    ) {
        client.register_endpoint_state().await.unwrap();
        client.stop().await.unwrap();
        drop(client);
        drop(runtime);
        self.restart(None).await;
    }
    /// The deployment's release signer, read while the daemon is stopped; the daemon is then
    /// started again and reconnected. Only some tests that share this fixture withdraw.
    #[allow(dead_code)]
    pub async fn release_signer(&mut self) -> rtk_crypto::SigningKey {
        drop(self.daemon.process.take());
        let key = second_device::release_signer(self.daemon.state.path());
        self.restart(None).await;
        key
    }
    /// As `space`'s creator, publish and sequence an authority revision for itself that adds
    /// `rights`.
    pub async fn grant_own_rights(&mut self, space: SpaceId, rights: &[&str]) {
        let (runtime, client) = self.offline().await;
        // Publishing authority needs fresh revocation, burn and KT marks, as the daemon's
        // effect-starting operations do.
        client.refresh_authority().await.unwrap();
        let principal = self.up.principal;
        let generation = runtime
            .endpoint()
            .space_info(space)
            .await
            .unwrap()
            .policy_generation;
        let mut granted = runtime
            .endpoint()
            .authority_view(space, principal)
            .await
            .unwrap()
            .rights;
        granted.extend(
            rights
                .iter()
                .map(|right| rtk_policy::Right::new(*right).unwrap()),
        );
        let published = runtime
            .endpoint()
            .publish_authority(
                space,
                principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(granted),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        client.flush();
        client.wait_accepted(published, WAIT).await.unwrap();
        self.online(runtime, client).await;
        tokio::time::timeout(WAIT, async {
            loop {
                let view = completed(
                    self.daemon
                        .call::<ops::SpaceGet>(&SpaceRequest { space })
                        .await,
                );
                if view.policy_generation > generation {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the authority revision is applied");
    }
    /// The confirming device lost the second controller key, or holds it again.
    pub fn confirming_device_holds_both_controllers(&self, both: bool) {
        self.phone
            .hold_recovery(both.then_some(&self.keys.recovery_controller));
    }
    pub async fn import(&self, canary: &Canary) -> (SecretHandleId, rtk_proto::Proposal) {
        self.import_with(canary, |_| {}).await
    }
    /// Import with the fixture's policy, adjusted by `adjust` before submission.
    pub async fn import_with(
        &self,
        canary: &Canary,
        adjust: impl FnOnce(&mut serde_json::Value),
    ) -> (SecretHandleId, rtk_proto::Proposal) {
        self.import_value(canary.value(), adjust).await
    }
    /// Import `value` with the fixture's policy, adjusted by `adjust` before submission.
    pub async fn import_value(
        &self,
        value: &[u8],
        adjust: impl FnOnce(&mut serde_json::Value),
    ) -> (SecretHandleId, rtk_proto::Proposal) {
        let (status, response) = self.submit(value, adjust).await;
        self.pending(status, response).await
    }
    /// Import the canary under a policy that expires `margin` after the import starts. An
    /// import that outlasts its own expiry is refused `policy-denied`, and that is all a slow
    /// host changes: the margin then grows to twice the time that import took, until an import
    /// beats it. The proposal that comes back is always a live one, whatever the host's speed,
    /// and the caller waits on its expiry instead of racing it.
    pub async fn import_expiring(
        &self,
        canary: &Canary,
        margin: DurationMs,
    ) -> (SecretHandleId, rtk_proto::Proposal) {
        let clock = &rtk_env::SystemClock;
        // Building the CLI is not the import, and must not count against its expiry.
        crate::support::binary("rtk-cli", "rtk").await;
        let mut margin = margin;
        loop {
            let started = std::time::Instant::now();
            let expiry = rtk_env::Clock::now(clock).saturating_add(margin);
            let (status, response) = self
                .submit(canary.value(), |metadata| {
                    metadata["policy"]["expiry"] = serde_json::json!(expiry);
                })
                .await;
            if response["reply"]["outcome"] != "policy-denied" {
                return self.pending(status, response).await;
            }
            assert!(
                rtk_env::Clock::now(clock) >= expiry,
                "the import was refused before its expiry passed: {response}"
            );
            margin = DurationMs::from_millis(2 * started.elapsed().as_millis() as u64);
        }
    }
    /// What `rtk secret put` answers for `value` under the fixture's policy, adjusted by
    /// `adjust` before submission.
    pub async fn submit(
        &self,
        value: &[u8],
        adjust: impl FnOnce(&mut serde_json::Value),
    ) -> (std::process::ExitStatus, serde_json::Value) {
        // A cold optimized CLI build can exceed the import policy lifetime.
        // Start that clock only after the command is available.
        crate::support::binary("rtk-cli", "rtk").await;
        let metadata = self.metadata(value.len(), adjust);
        self.daemon
            .cli(
                &["secret", "put", "--metadata", &metadata.to_string()],
                Some(value),
            )
            .await
    }
    /// `rtk secret put --webhook-secret` (§17.3): the CLI makes the secret, hands it to the custodian
    /// under the fixture's policy adjusted by `adjust`, and shows it once for the other side.
    pub async fn webhook_secret(
        &self,
        adjust: impl FnOnce(&mut serde_json::Value),
    ) -> (SecretHandleId, rtk_proto::Proposal, String) {
        let metadata = self.metadata(0, |metadata| {
            metadata["kind"] = "mac-key".into();
            adjust(metadata);
        });
        let (status, response) = self
            .daemon
            .cli(
                &[
                    "secret",
                    "put",
                    "--webhook-secret",
                    "--metadata",
                    &metadata.to_string(),
                ],
                None,
            )
            .await;
        let shown = response["reply"]["result"]["webhook_secret"]
            .as_str()
            .unwrap_or_else(|| panic!("the secret is shown once"))
            .to_owned();
        let (handle, proposal) = self.pending(status, response).await;
        (handle, proposal, shown)
    }
    /// Have the custodian generate `generate` (§7.11 "generate") under the fixture's policy,
    /// adjusted by `adjust`: nothing is uploaded. The put creates the secret at once, or, when
    /// the policy carries pass-through uses whose controller grants need the ceremony, asks for
    /// its activation. `rotates` names the handle whose next generation this is (§7.11
    /// "rotate").
    pub async fn generate(
        &self,
        generate: serde_json::Value,
        rotates: Option<SecretHandleId>,
        adjust: impl FnOnce(&mut serde_json::Value),
    ) -> (SecretHandleId, Result<SecretCreated, rtk_proto::Proposal>) {
        let metadata = self.metadata(0, |metadata| {
            metadata["origin"] = "generate".into();
            metadata["declared_entropy_bits"] = serde_json::Value::Null;
            adjust(metadata);
        });
        let mut request = serde_json::json!({"metadata": metadata, "generate": generate});
        if let Some(handle) = rotates {
            request["rotates"] = serde_json::json!(handle);
        }
        let (status, response) = self
            .daemon
            .cli(&["secret", "put", "--metadata", &request.to_string()], None)
            .await;
        if status.success() {
            let created: SecretCreated =
                serde_json::from_value(response["reply"]["result"].clone())
                    .unwrap_or_else(|_| panic!("a generated secret: {response}"));
            return (created.secret.handle.decode().unwrap().id(), Ok(created));
        }
        assert_eq!(
            response["reply"]["outcome"],
            "ceremony-required",
            "generate decision: {response}; daemon diagnostics: {}",
            String::from_utf8_lossy(&self.daemon.process.as_ref().unwrap().stderr())
        );
        let (handle, proposal) = self.proposal(&response).await;
        (handle, Err(proposal))
    }
    /// Have the custodian redeem `code` (`code [LF verifier]`) at the fixture API's token
    /// endpoint (§7.11 "exchange"): the CLI streams the code straight to the custodian, which
    /// holds it until the activation.
    pub async fn exchange(&self, code: &[u8]) -> (SecretHandleId, rtk_proto::Proposal) {
        self.exchange_with(code, |_| {}).await
    }
    /// The same with the put's request adjusted by `adjust`.
    pub async fn exchange_with(
        &self,
        code: &[u8],
        adjust: impl FnOnce(&mut serde_json::Value),
    ) -> (SecretHandleId, rtk_proto::Proposal) {
        // The issuer documents its tokens as 64 hexadecimal characters: 256 bits.
        let metadata = self.metadata(code.len(), |metadata| {
            metadata["origin"] = "exchange".into();
        });
        let mut request = serde_json::json!({
            "metadata": metadata,
            "exchange": {
                "token_url": format!("{}/oauth/token", self.api.origin()),
                "client_id": rtk_testkit::credential_api::OAUTH_CLIENT,
                "redirect_uri": "https://localhost/callback"
            }
        });
        adjust(&mut request);
        let (status, response) = self
            .daemon
            .cli(
                &["secret", "put", "--metadata", &request.to_string()],
                Some(code),
            )
            .await;
        self.pending(status, response).await
    }
    /// Ask for a token the fixture API issues with `key` (§7.11 "exchange"), usable for `minutes`,
    /// through `rtk secret put`: nothing is uploaded.
    #[allow(dead_code)] // Only the program about cloud keys builds the adapter.
    pub async fn mint(&self, key: SecretHandleId, minutes: u64) -> serde_json::Value {
        let metadata = self.metadata(0, |metadata| {
            metadata["origin"] = "exchange".into();
            metadata["policy"]["expiry"] = serde_json::json!(
                rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(DurationMs::from_mins(minutes))
            );
        });
        let request = serde_json::json!({"metadata": metadata, "mint": {"key": key}});
        let (status, response) = self
            .daemon
            .cli(&["secret", "put", "--metadata", &request.to_string()], None)
            .await;
        assert!(!status.success(), "{response}");
        response
    }
    /// The proposal a put named.
    pub async fn proposal(
        &self,
        response: &serde_json::Value,
    ) -> (SecretHandleId, rtk_proto::Proposal) {
        let proposal = serde_json::from_value(response["reply"]["proposal_id"].clone()).unwrap();
        let view = completed(
            self.daemon
                .call::<ops::ProposalGet>(&ProposalRequest { proposal })
                .await,
        );
        let proposal = view.proposal.decode().unwrap();
        let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
        (policy.handle, proposal)
    }
    /// The fixture's import metadata for a value of `value_len` bytes, adjusted by `adjust`.
    pub fn metadata(
        &self,
        value_len: usize,
        adjust: impl FnOnce(&mut serde_json::Value),
    ) -> serde_json::Value {
        let golden: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../rtk-api/tests/golden/requests.json"
        ))
        .unwrap();
        let mut metadata = golden["secret.put"]["metadata"].clone();
        metadata["space"] = serde_json::json!(self.up.solo.space);
        metadata["recipients"] = serde_json::json!([self.up.principal]);
        metadata["display_name"] = "pinned e2e credential".into();
        metadata["origin"] = "import".into();
        metadata["value_len"] = value_len.into();
        metadata["declared_entropy_bits"] = 256.into();
        metadata["policy"]["budget"] = serde_json::json!({"mode":"partitioned","uses":2,"slices":[{"recipient":self.up.principal,"size":2}]});
        metadata["policy"]["expiry"] = serde_json::json!(
            rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_days(90))
        );
        metadata["policy"]["q_l"] = 16.into();
        metadata["policy"]["require_charged"] = false.into();
        metadata["policy"]["acknowledgments"] =
            serde_json::json!(["acknowledged: reveal-equivalent"]);
        metadata["policy"]["contained_uses"] = serde_json::json!([{"form":{"kind":"http-header","name":"authorization"},"destination":{"kind":"origin","origin":self.api.origin(),"method":"GET","path_prefix":"/resource"},"rate":{"uses":10,"per":60_000}}]);
        adjust(&mut metadata);
        let _: SecretMetadataInput = serde_json::from_value(metadata.clone())
            .expect("fixture uses the public secret metadata contract");
        metadata
    }
    /// The proposal an import left pending activation.
    async fn pending(
        &self,
        status: std::process::ExitStatus,
        response: serde_json::Value,
    ) -> (SecretHandleId, rtk_proto::Proposal) {
        assert!(!status.success(), "an upload is still pending activation");
        assert_eq!(
            response["reply"]["outcome"],
            "imported, pending-activation",
            "import metadata decision: {response}; daemon diagnostics: {}",
            String::from_utf8_lossy(&self.daemon.process.as_ref().unwrap().stderr())
        );
        self.proposal(&response).await
    }
    pub async fn confirm(&self, proposal: &rtk_proto::Proposal) -> ConfirmRequest {
        self.confirm_on(&self.phone, proposal).await
    }
    /// The same on `phone`, which decides for whom it was linked to.
    pub async fn confirm_on(
        &self,
        phone: &SecondDevice,
        proposal: &rtk_proto::Proposal,
    ) -> ConfirmRequest {
        let command = phone.command(
            &self.binary,
            &[
                "secret-confirm",
                "--state-dir",
                phone.state.to_str().unwrap(),
            ],
        );
        let captures = self.daemon.state.path().join("captures");
        let proposal = proposal.clone();
        tokio::task::spawn_blocking(move || {
            let mut process = Process::spawn(command, &captures, "confirming-device");
            let mut stdin = process.child.stdin.take().unwrap();
            let bytes = rtk_codec::to_vec(&proposal).unwrap();
            stdin
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .unwrap();
            stdin.write_all(&bytes).unwrap();
            let until = std::time::Instant::now() + WAIT;
            let rendered = loop {
                let bytes = process.stdout();
                if bytes.ends_with(b"\n") && !bytes.is_empty() {
                    break serde_json::from_slice::<serde_json::Value>(&bytes).unwrap();
                }
                assert!(
                    process.child.try_wait().unwrap().is_none(),
                    "confirming device failed before rendering"
                );
                assert!(
                    std::time::Instant::now() < until,
                    "confirming device rendering deadline"
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            // A pass-through use is shown reveal-equivalent; a policy without one is not.
            let (policy, _) =
                rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
            assert_eq!(
                rendered["rendered"]
                    .as_str()
                    .unwrap()
                    .contains("reveal-equivalent"),
                policy.uses.iter().any(|clause| clause.class
                    == rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4))
            );
            if policy.acknowledgments.accept_unevidenced_recovery {
                let shown = rendered["rendered"].as_str().unwrap();
                assert!(
                    shown.contains("recovery sum ") && shown.contains("unevidenced live values 2"),
                    "{shown}"
                );
            }
            // The human is shown how long the credential will really live, as a date.
            assert!(
                rendered["rendered"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("until {} (about", policy.expires.rfc3339())),
                "{rendered}"
            );
            // The test plays the human: it types back the code this device printed. A real
            // human compares the code shown on both sides (§20.1); the digest is checked below.
            stdin
                .write_all(format!("CONFIRM {}\n", rendered["code"].as_str().unwrap()).as_bytes())
                .unwrap();
            drop(stdin);
            assert!(
                process.child.wait().unwrap().success(),
                "confirming device exited successfully"
            );
            let response = process.stdout();
            let request: ConfirmRequest =
                serde_json::from_slice(response.split(|byte| *byte == b'\n').nth(1).unwrap())
                    .unwrap();
            let grants: Vec<_> = request
                .secret_grants
                .iter()
                .map(|grant| grant.decode().unwrap())
                .collect();
            // What the device showed, and the human confirmed, covers the activation and these
            // exact controller grants.
            assert_eq!(
                rendered["digest"],
                data_encoding::HEXLOWER.encode(
                    &rtkd_core::ops::secret::render_activation(&proposal, &grants)
                        .unwrap()
                        .1
                        .0
                )
            );
            request
        })
        .await
        .unwrap()
    }
    /// The person decides `proposal`, which asks for something else than a secret, on their phone:
    /// what it showed them, and their answer.
    pub async fn decide(&self, proposal: &rtk_proto::Proposal) -> (String, ConfirmRequest) {
        let mut command = self.phone.command(
            &self.binary,
            &[
                "secret-confirm",
                "--state-dir",
                self.phone.state.to_str().unwrap(),
            ],
        );
        let proposal = rtk_codec::to_vec(proposal).unwrap();
        tokio::task::spawn_blocking(move || {
            use std::io::BufRead as _;
            let mut device = command
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = device.stdin.take().unwrap();
            input
                .write_all(&(proposal.len() as u32).to_be_bytes())
                .unwrap();
            input.write_all(&proposal).unwrap();
            let mut lines = std::io::BufReader::new(device.stdout.take().unwrap()).lines();
            let shown: serde_json::Value =
                serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
            writeln!(input, "CONFIRM {}", shown["code"].as_str().unwrap()).unwrap();
            let answer = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
            assert!(device.wait().unwrap().success());
            (shown["rendered"].as_str().unwrap().to_owned(), answer)
        })
        .await
        .unwrap()
    }
    /// The grants the confirming device's controller signs for the uses of `proposal`.
    pub fn grants(
        &self,
        proposal: &rtk_proto::Proposal,
    ) -> Vec<rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>> {
        let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
        policy
            .uses
            .iter()
            .filter_map(|clause| Some((clause, policy.needed_grant(clause)?)))
            .map(|(clause, kind)| {
                rtk_proto::Signed::sign(
                    rtk_secrets::policy::ControllerGrant {
                        acknowledgment: kind.acknowledgment().into(),
                        kind,
                        creator: policy.creator,
                        handle: policy.handle,
                        generation: policy.generation,
                        recipient: policy.creator,
                        destination: clause.destination.clone(),
                        use_name: clause.name.clone(),
                        expires: policy.expires,
                    },
                    &self.keys.controller,
                )
                .unwrap()
            })
            .collect()
    }
    /// A confirmation request for `proposal` with explicit ceremony inputs, for the guards that
    /// must refuse it. `rendered` is what the signing device claims it showed.
    #[allow(clippy::too_many_arguments)]
    pub fn crafted(
        proposal: &rtk_proto::Proposal,
        key: &rtk_crypto::SigningKey,
        device: DeviceId,
        rendered: rtk_proto::RenderedDigest,
        channel: rtk_proto::CeremonyChannel,
        decision: rtk_proto::CeremonyDecision,
        confirmed_at: Timestamp,
        grants: &[rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>],
    ) -> ConfirmRequest {
        let confirmation = rtk_proto::Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision,
                rendered,
                channel,
                device,
                confirmed_at,
            },
            key,
        )
        .unwrap();
        ConfirmRequest {
            proposal: proposal.id,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
            secret_grants: grants
                .iter()
                .map(|grant| Rce::new(grant).unwrap())
                .collect(),
        }
    }
    /// Send a message to the solo space and burn it through the public API.
    pub async fn send_and_burn(&self, text: &str) {
        let golden: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../rtk-api/tests/golden/requests.json"
        ))
        .unwrap();
        let mut send = golden["message.send"].clone();
        send["space"] = serde_json::json!(self.up.solo.space);
        send["text"] = text.into();
        let mut key = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
        send["idempotency_key"] = serde_json::json!(RequestId::from_bytes(key));
        let queued = self
            .daemon
            .call::<ops::MessageSend>(&serde_json::from_value(send).unwrap())
            .await;
        assert!(matches!(
            queued.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ));
        let sent = tokio::time::timeout(WAIT, async {
            loop {
                let page = completed(
                    self.daemon
                        .call::<ops::MessageSearch>(&SearchRequest {
                            space: Some(self.up.solo.space),
                            query: text.into(),
                            page: PageRequest {
                                space: Some(self.up.solo.space),
                                cursor: None,
                                limit: 32,
                            },
                        })
                        .await,
                );
                if let Some(message) = page
                    .items
                    .into_iter()
                    .find(|item| item.text.as_deref() == Some(text))
                {
                    return message;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the sent message is sequenced");
        let burned = completed(
            self.daemon
                .call::<ops::Burn>(&BurnRequest {
                    preserve_for_report: None,
                    message: sent.message,
                })
                .await,
        );
        assert!(burned.seq.0 > 0, "the burn is sequenced");
    }
    /// The signed records that actually reached the space, in sequenced order.
    pub async fn ledger(&mut self, handle: SecretHandleId) -> Vec<rtk_custodian::UseLedgerEntry> {
        let (runtime, client) = self.offline().await;
        let endpoint = runtime.endpoint();
        let mut entries = Vec::new();
        for message in endpoint.history(self.up.solo.space).await.unwrap() {
            if message.kind == rtk_types::Kind::Control
                && let Ok(body) = endpoint.body(message.message).await
                && let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
                    body.payload
                && name == "rtk.secret.use-ledger/1"
            {
                let entry: rtk_proto::Signed<rtk_custodian::UseLedgerEntry> =
                    rtk_codec::from_slice(&body).unwrap();
                if entry.statement.handle == handle {
                    entries.push(entry.statement);
                }
            }
        }
        client.register_endpoint_state().await.unwrap();
        client.stop().await.unwrap();
        entries
    }
    pub async fn stop(&mut self) {
        drop(self.daemon.process.take());
        drop(self.broker.take());
        if let Some(pg) = &mut self.env.pg {
            pg.cluster.stop("primary").await;
        }
    }
}

/// Freeze only the endpoint process this fixture created; scan its environment and every
/// readable userspace mapping coherently. Kernel vvar pages cannot hold application values.
pub fn scan_endpoint(scanner: &CanaryScanner, pid: u32) {
    use std::os::unix::fs::FileExt;
    struct Resume(nix::unistd::Pid);
    impl Drop for Resume {
        fn drop(&mut self) {
            let _ = nix::sys::signal::kill(self.0, nix::sys::signal::Signal::SIGCONT);
        }
    }
    let process = nix::unistd::Pid::from_raw(pid as i32);
    nix::sys::signal::kill(process, nix::sys::signal::Signal::SIGSTOP).unwrap();
    let _resume = Resume(process);
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .all(|entry| {
                std::fs::read_to_string(entry.unwrap().path().join("status"))
                    .unwrap()
                    .lines()
                    .any(|line| line.starts_with("State:") && line.contains("T (stopped)"))
            })
        {
            break;
        }
        assert!(std::time::Instant::now() < until);
        std::thread::yield_now();
    }
    assert!(
        scanner
            .scan_file(format!("/proc/{pid}/environ"))
            .unwrap()
            .is_empty(),
        "canary reached endpoint environment"
    );
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let memory = std::fs::File::open(format!("/proc/{pid}/mem"))
        .expect("endpoint memory must be readable by its owning fixture");
    let pages = std::fs::File::open(format!("/proc/{pid}/pagemap"))
        .expect("pagemap is required for a complete memory scan");
    let smaps = std::fs::read_to_string(format!("/proc/{pid}/smaps")).unwrap();
    let page_size = smaps
        .lines()
        .find_map(|line| {
            line.strip_prefix("KernelPageSize:")
                .and_then(|text| text.split_whitespace().next())
                .and_then(|number| number.parse::<usize>().ok())
        })
        .unwrap()
        * 1024;
    let mut bytes = zeroize::Zeroizing::new(vec![0; page_size]);
    let mut previous = zeroize::Zeroizing::new(Vec::new());
    let mut mappings = 0;
    let mut scanned_pages = 0;
    for line in maps.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if !fields[1].starts_with('r') || line.contains("[vvar") || line.contains("[vsyscall]") {
            continue;
        }
        let (first, last) = fields[0].split_once('-').unwrap();
        let mut at = u64::from_str_radix(first, 16).unwrap();
        let end = u64::from_str_radix(last, 16).unwrap();
        previous.clear();
        while at < end {
            let mut flags = [0; 8];
            pages
                .read_exact_at(&mut flags, (at / page_size as u64) * 8)
                .unwrap();
            let flags = u64::from_ne_bytes(flags);
            // Linux 6.15+: bit 58 denotes MADV_GUARD_INSTALL, which has no readable
            // application bytes even when its enclosing VMA has read/write permission.
            if flags & (1u64 << 58) != 0 {
                previous.clear();
                at += page_size as u64;
                continue;
            }
            // Absent anonymous pages contain no application bytes. Mutable file mappings
            // are read even when evicted; complete file scans cover their backing too.
            let mutable_file =
                fields[1].contains('w') && fields.get(5).is_some_and(|path| path.starts_with('/'));
            if flags & ((1u64 << 63) | (1u64 << 62)) == 0 && !mutable_file {
                previous.clear();
                at += page_size as u64;
                continue;
            }
            let count = bytes.len().min((end - at) as usize);
            memory
                .read_exact_at(&mut bytes[..count], at)
                .unwrap_or_else(|error| {
                    panic!("cannot read application mapping {line}; page flags {flags:#x}: {error}")
                });
            let mut window = zeroize::Zeroizing::new(previous.to_vec());
            window.extend_from_slice(&bytes[..count]);
            assert!(
                scanner.scan(&window).is_empty(),
                "canary reached endpoint memory"
            );
            previous.clear();
            previous.extend_from_slice(&window[window.len().saturating_sub(1024)..]);
            scanned_pages += 1;
            at += count as u64;
        }
        mappings += 1;
    }
    assert!(scanned_pages > 100, "scan covers actual application memory");
    assert!(mappings > 10, "scan covers heap, stacks and image mappings");
}

/// The confirming device's reveal session (`rtkd device reveal`), given what `rtk secret reveal`
/// prints, as a person carries it over: it hands out the
/// key it generated, confirms the reveal proposal made for that key, and finally shows the value
/// sealed to it. Its captures live in the confirming device's own directory, apart from the
/// importing daemon's.
pub struct RevealDevice {
    process: Process,
    stdin: std::process::ChildStdin,
    lines: usize,
}
impl RevealDevice {
    pub fn start(fixture: &Fixture) -> Self {
        let command = fixture.phone.command(
            &fixture.binary,
            &[
                "device",
                "reveal",
                "--state-dir",
                fixture.phone.state.to_str().unwrap(),
            ],
        );
        let mut process = Process::spawn(
            command,
            &fixture.second.path().join("captures"),
            "reveal-device",
        );
        let stdin = process.child.stdin.take().unwrap();
        Self {
            process,
            stdin,
            lines: 0,
        }
    }
    /// The next JSON line the device printed.
    pub fn line(&mut self) -> serde_json::Value {
        let until = std::time::Instant::now() + WAIT;
        loop {
            let bytes = self.process.stdout();
            let complete: Vec<_> = bytes.split(|byte| *byte == b'\n').collect();
            if complete.len() > self.lines + 1 {
                self.lines += 1;
                return serde_json::from_slice(complete[self.lines - 1]).unwrap();
            }
            assert!(
                self.process.child.try_wait().unwrap().is_none(),
                "reveal device ended: {}",
                String::from_utf8_lossy(&self.process.stderr())
            );
            assert!(std::time::Instant::now() < until, "reveal device deadline");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    pub fn reveal_key(&mut self) -> [u8; 32] {
        let line = self.line();
        data_encoding::HEXLOWER
            .decode(line["reveal_key"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap()
    }
    fn send<T: serde::Serialize + serde::de::DeserializeOwned>(&mut self, field: &str, value: &T) {
        let artifact = serde_json::json!({ field: Rce::new(value).unwrap() });
        let line = serde_json::json!({"reply": {"status": "completed", "result": artifact}});
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }
    /// Show the device the proposal, play the human typing back the rendered code, and return
    /// the confirmation request it produced with the rendering.
    pub fn confirm(
        &mut self,
        proposal: &rtk_proto::Proposal,
    ) -> (serde_json::Value, ConfirmRequest) {
        self.send("proposal", proposal);
        let rendered = self.line();
        self.stdin
            .write_all(format!("CONFIRM {}\n", rendered["code"].as_str().unwrap()).as_bytes())
            .unwrap();
        self.stdin.flush().unwrap();
        let request = serde_json::from_value(self.line()).unwrap();
        (rendered, request)
    }
    /// Hand the device a proposal, then stay silent with its input still open. Returns how long
    /// the device waited after rendering it before it gave up, and its diagnostics.
    pub fn lapse(mut self, proposal: &rtk_proto::Proposal) -> (Duration, String) {
        self.send("proposal", proposal);
        self.line();
        let rendered = std::time::Instant::now();
        loop {
            if let Some(status) = self.process.child.try_wait().unwrap() {
                assert!(!status.success(), "a lapsed decision is no confirmation");
                return (
                    rendered.elapsed(),
                    String::from_utf8_lossy(&self.process.stderr()).into_owned(),
                );
            }
            assert!(
                rendered.elapsed() < WAIT,
                "the device outlived its deadline"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    /// Hand the device the sealed value; it opens and shows it on its own output.
    pub fn show(mut self, sealed: &rtk_proto::SecretEnvelope) -> serde_json::Value {
        self.send("sealed", sealed);
        let shown = self.line();
        assert!(self.process.child.wait().unwrap().success());
        shown
    }
}
