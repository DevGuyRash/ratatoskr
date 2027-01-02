//! Shared test support: a custodian over a real SQLite file, a creator with a capability root,
//! policies, cells, passports and HTTPS fakes on loopback behind rtk-testkit's test CA.
#![allow(dead_code)]

pub mod dpop;

use rtk_crypto::rand_core::{OsRng, RngCore};
use rtk_crypto::{
    ComputePool, KeyClass, KeyStore, MemoryKeyStore, SigningKey, VerifyingKey, X25519Public,
};
use rtk_custodian::adapter::ParamMap;
use rtk_custodian::protocol::{
    AcceptFacts, CreatorContext, GateFacts, IngestAnswer, UseAnswer, UseCall, ValueSource,
};
use rtk_custodian::{
    CellBackend, CellKind, ConformanceInput, Custodian, CustodianConfig, NetworkConfig,
    PolicyBundle, StoreConfig,
};
use rtk_env::{Clock, ManualClock};
use rtk_policy::{CapabilityIssuer, CapabilityRoot};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, CustodianRecipient,
    IngestOrigin, IngestRequest, SecretPayload, Signed, UseEffect, UseRequest, UseResult,
};
use rtk_secrets::budget::{BudgetMode, BudgetPolicy, Rate, SliceGrant};
use rtk_secrets::custody::{CapabilityEvidence, Conformance};
use rtk_secrets::ledger::Charge;
use rtk_secrets::policy::{
    Acknowledgments, Destination, Parameter, Recipient, Reveal, UseClause, UseForm, UsePolicy,
};
use rtk_secrets::{CellId, CustodianId, SliceId};
use rtk_types::{
    CustodianClass, DeviceId, DurationMs, EffectClass, EnforcementClass, Generation, LineageId,
    MraClass, PrincipalId, RequestId, SecretHandle, SecretHandleId, SecretKind, SpaceId, Timestamp,
    UseClass, defaults,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

mod evidence;
pub use evidence::*;

pub fn reviewed(adapter: &str) -> String {
    rtk_custodian::adapter::review_identity(adapter)
}

#[cfg(feature = "adapter-reference")]
pub fn review_read(custodian: &Custodian, origin: &str) {
    use rtk_custodian::adapter::twin_review::{Acceptance, Review};
    let review = Review {
        build: reviewed("acme-http"),
        operation: "get_order".into(),
        origin: origin.into(),
        token_url: format!("{origin}/token"),
        reviewer: "fixture".into(),
        date: "2026-01-01".into(),
        open_findings: vec![],
        independent_issuance: true,
        identical_scope: true,
        identity_blind: true,
        projection_reviewed: true,
    };
    let signer = SigningKey::generate(&mut OsRng, KeyClass::ReleaseSigner);
    let signers = rtk_kt::ReleaseSignerSet::new(vec![signer.verifying_key()], 1).unwrap();
    let signature =
        rtk_kt::sign_release(&signer, "fixture/log", 0, &review.artifact().unwrap()).unwrap();
    custodian
        .accept_reference_review(
            Acceptance {
                review,
                signatures: vec![signature],
            },
            &signers,
        )
        .unwrap();
}

pub const START: Timestamp = Timestamp::from_millis(1_791_000_000_000);

pub fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}

pub fn space() -> SpaceId {
    SpaceId::from_bytes([9; 16])
}

pub fn random16() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn random32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// The agent every test secret is delivered to.
pub const AGENT: u8 = 2;

/// A secret's creator: a principal with its capability root.
pub struct Creator {
    pub principal: PrincipalId,
    pub issuer: CapabilityIssuer,
    pub root: CapabilityRoot,
}

impl Creator {
    pub fn new(n: u8) -> Self {
        let issuer = CapabilityIssuer::from_bytes(&[n; 32]);
        Self {
            principal: principal(n),
            root: issuer.root().unwrap(),
            issuer,
        }
    }

    pub fn context(&self) -> CreatorContext {
        CreatorContext {
            principal: self.principal,
            root: self.root,
            source: ValueSource::Stdin,
            unconfined_same_user_agent: false,
        }
    }

    /// A capability token for `policy`, holder-bound to `holder`, valid for up to an hour.
    pub fn token(&self, policy: &UsePolicy, holder: &VerifyingKey, now: Timestamp) -> Vec<u8> {
        let expires = policy
            .expires
            .min(now.checked_add(DurationMs::from_mins(60)).unwrap());
        rtk_secrets::policy::PolicyCredential::mint(
            policy.clone(),
            &self.issuer,
            holder.to_bytes(),
            now,
            expires,
            &mut OsRng,
        )
        .unwrap()
        .token()
        .to_bytes()
    }

    /// The policy bundle a `secret` message carries, with a token bound to the agent's key.
    pub fn bundle(&self, policy: &UsePolicy, now: Timestamp) -> Vec<u8> {
        let holder = SigningKey::generate(&mut OsRng, KeyClass::Session).verifying_key();
        PolicyBundle {
            pair: None,
            policy: policy.clone(),
            root: None,
            relays: vec![],
            token: self.token(policy, &holder, now),
            grant: None,
            activation: None,
            grants: vec![],
        }
        .encode()
        .unwrap()
    }

    /// The ingest metadata for `policy`, sealed to `custodian`.
    pub fn request(
        &self,
        policy: &UsePolicy,
        origin: IngestOrigin,
        custodian: X25519Public,
        value_len: usize,
        now: Timestamp,
    ) -> IngestRequest {
        IngestRequest {
            space: space(),
            display_name: "ak1".into(),
            kind: policy.evidence.kind,
            origin,
            // The creator's declared min-entropy; an imported or exchanged value's H is the
            // smaller of this and the custodian's own estimate.
            declared_entropy_bits: Some(128),
            policy: self.bundle(policy, now),
            recipients: vec![CustodianRecipient {
                principal: principal(AGENT),
                device: DeviceId::from_bytes([AGENT; 16]),
                custodian_key: custodian,
            }],
            value_len: value_len as u64,
        }
    }

    pub fn facts(&self, origin: IngestOrigin) -> AcceptFacts {
        AcceptFacts {
            repair: None,
            standing: None,
            creator_root: self.root,
            space: space(),
            sequencer: None,
            origin,
            relay_signers: vec![],
            activation: None,
            recipient_root: None,
            held_before: false,
        }
    }

    /// The creator's confirmation, on its confirming device, of an import's activation.
    pub fn confirm(
        &self,
        device: &SigningKey,
        handle: SecretHandleId,
        generation: Generation,
        now: Timestamp,
    ) -> Signed<CeremonyConfirmation> {
        let version = rtk_custodian::ingest::version_id(handle, generation);
        Signed::sign(
            CeremonyConfirmation {
                proposal: rtk_types::ProposalId::from_bytes(random16()),
                class: CeremonyClass::HumanApproval,
                decision: CeremonyDecision::Confirm,
                rendered: rtk_custodian::ingest::activation_digest(handle, version, self.principal),
                channel: CeremonyChannel::SeparateDevice,
                device: DeviceId::from_bytes([3; 16]),
                confirmed_at: now,
            },
            device,
        )
        .unwrap()
    }
}

impl Creator {
    /// The confirmation of an activation that grants pass-through uses: the confirming device
    /// signs the whole policy together with the controller grants it rendered.
    pub fn confirm_with_grants(
        &self,
        device: &SigningKey,
        policy: &UsePolicy,
        grants: &[rtk_secrets::policy::SignedGrant],
        now: Timestamp,
    ) -> Signed<CeremonyConfirmation> {
        let mut confirmation = self.confirm(device, policy.handle, policy.generation, now);
        confirmation.statement.rendered =
            rtk_custodian::ingest::activation_grant_digest(policy, grants);
        Signed::sign(confirmation.statement, device).unwrap()
    }
}

/// The controller's signed pass-through grant of `clause` to the agent, acknowledging the use
/// reveal-equivalent, as the gate hands it with a reveal-equivalent use.
pub fn grant(
    creator: &Creator,
    policy: &UsePolicy,
    clause: &UseClause,
    now: Timestamp,
) -> rtk_custodian::protocol::GrantFacts {
    let key = SigningKey::generate(&mut OsRng, KeyClass::Controller);
    rtk_custodian::protocol::GrantFacts {
        grant: rtk_secrets::policy::SignedGrant::sign(
            rtk_secrets::policy::ControllerGrant {
                kind: rtk_secrets::policy::ControllerGrantKind::PassThrough,
                creator: creator.principal,
                handle: policy.handle,
                generation: policy.generation,
                recipient: principal(AGENT),
                destination: clause.destination.clone(),
                use_name: clause.name.clone(),
                expires: policy.expires,
                acknowledgment: "acknowledged: reveal-equivalent".into(),
            },
            &key,
        )
        .unwrap(),
        key: Some(key.verifying_key()),
        passkey: None,
        human: true,
        separation: rtk_types::ControllerSeparation::Cc1,
        user_verified: true,
        ceremony_completed: now < policy.expires,
    }
}

pub fn device_key() -> SigningKey {
    SigningKey::generate(&mut OsRng, KeyClass::Device)
}

/// The class this test custodian earns: SC-1 on a declared basis (every construction listed,
/// no vendor attestation).
pub fn conformance() -> ConformanceInput {
    ConformanceInput {
        issued_at: START,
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
        constructions: vec!["linux-system: separate custodian service user".into()],
    }
}

/// One custodian's process environment: its database directory, key store, clock and pool.
pub struct Env {
    pub dir: tempfile::TempDir,
    pub key_store: Arc<dyn KeyStore>,
    pub clock: Arc<ManualClock>,
    pub compute: Arc<ComputePool>,
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}

impl Env {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            key_store: Arc::new(MemoryKeyStore::new()),
            clock: Arc::new(ManualClock::new(START)),
            compute: Arc::new(
                ComputePool::new(
                    NonZeroUsize::new(2).unwrap(),
                    NonZeroUsize::new(256).unwrap(),
                )
                .unwrap(),
            ),
        }
    }

    pub fn db(&self) -> PathBuf {
        self.dir.path().join("custodian.db")
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    pub fn config(&self) -> CustodianConfig {
        CustodianConfig {
            deployment_keys: None,
            verifier: None,
            store: StoreConfig::Sqlite(self.db()),
            key_store: self.key_store.clone(),
            clock: self.clock.clone(),
            network: None,
            compute: self.compute.clone(),
            conformance: conformance(),
            cells: CellBackend::Unavailable,
            rng: Box::new(OsRng),
            bounds: Default::default(),
            designations: rtk_custodian::Designations::load(self.dir.path()).unwrap(),
            reviewed_adapters: Default::default(),
        }
    }

    pub async fn open(&self) -> Custodian {
        Custodian::open(self.config()).await.unwrap()
    }

    /// Wait until a dropped custodian's store connection closed (a finished use's task may
    /// briefly outlive the answer): SQLite then checkpoints and removes its log files.
    pub async fn closed(&self) {
        let logs = ["custodian.db-wal", "custodian.db-shm"].map(|name| self.dir.path().join(name));
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while logs.iter().any(|log| log.exists()) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the custodian store closed");
    }

    /// An operator's copy of the dropped custodian's database; the key store is not part of it.
    pub async fn snapshot(&self) -> tempfile::TempDir {
        self.closed().await;
        let backup = tempfile::tempdir().unwrap();
        std::fs::copy(self.db(), backup.path().join("custodian.db")).unwrap();
        backup
    }

    /// Put a [`Self::snapshot`] back in place of the dropped custodian's database.
    pub async fn restore(&self, backup: &tempfile::TempDir) {
        self.closed().await;
        std::fs::copy(backup.path().join("custodian.db"), self.db()).unwrap();
    }
}

pub fn evidence(kind: SecretKind) -> CapabilityEvidence {
    CapabilityEvidence {
        kind,
        recognized_kind: None,
        policy_decrypts: false,
        policy_mints: false,
        destination_mints: false,
        issuer_scope_mints: false,
        creator_declares_minting: false,
        production: false,
    }
}

/// A bound-use clause `bound:<adapter>:<operation>`.
pub fn bound(
    adapter: &str,
    operation: &str,
    domain: &str,
    destination: Destination,
    class: MraClass,
    effect: EffectClass,
) -> UseClause {
    UseClause {
        name: format!("bound:{adapter}:{operation}"),
        form: UseForm::Bound {
            adapter: adapter.into(),
            operation: operation.into(),
            domain: domain.into(),
        },
        destination,
        class: UseClass::Mediated(class),
        parameters: BTreeMap::new(),
        effect,
        charged: false,
        response_alphabet: Charge::bits(1).unwrap(),
        rate: Some(Rate {
            count: 1000,
            per: DurationMs::from_mins(1),
        }),
        twin: None,
    }
}

pub fn executable() -> Destination {
    Destination::Executable {
        digest: [5; 32],
        arguments: vec![],
    }
}

/// A policy for the agent through `custodian`, partitioned with `count` uses (or uncounted).
pub fn policy(
    creator: &Creator,
    custodian: X25519Public,
    kind: SecretKind,
    uses: Vec<UseClause>,
    count: Option<u64>,
    now: Timestamp,
) -> UsePolicy {
    let custodian = CustodianId::from(custodian);
    UsePolicy {
        handle: SecretHandleId::from_bytes(random16()),
        lineage: LineageId::from_bytes(random16()),
        creator: creator.principal,
        generation: Generation(1),
        evidence: evidence(kind),
        recipients: vec![Recipient {
            device: None,
            principal: principal(AGENT),
            agent: true,
            custodian,
        }],
        uses,
        relay: None,
        depth: 0,
        budget: match count {
            Some(n) => BudgetPolicy {
                carry: None,
                grown: None,
                mode: BudgetMode::Partitioned,
                count: Some(n),
                slices: vec![SliceGrant {
                    id: SliceId(random16()),
                    custodian,
                    size: n,
                }],
            },
            None => BudgetPolicy {
                carry: None,
                grown: None,
                mode: BudgetMode::None,
                count: None,
                slices: vec![],
            },
        },
        expires: now.checked_add(DurationMs::from_mins(24 * 60)).unwrap(),
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Acknowledgments::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: None,
        carry_key: None,
        leak_holders: None,
        revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
    }
}

/// The sealed payload of an answer, or a panic naming what came back instead.
pub fn sealed(answer: IngestAnswer) -> SecretPayload {
    match answer {
        IngestAnswer::Sealed { payload, .. } => payload,
        other => panic!("expected a sealed secret, got {other:?}"),
    }
}

/// Import `value` with `rtk secret put`'s path and activate it with the creator's ceremony;
/// returns the sealed `secret` message.
pub async fn import_payload(
    custodian: &Custodian,
    creator: &Creator,
    policy: &UsePolicy,
    value: &[u8],
    now: Timestamp,
) -> SecretPayload {
    let key = custodian.identity().custodian_key;
    let request = creator.request(policy, IngestOrigin::Import, key, value.len(), now);
    let answer = custodian
        .put(&creator.context(), request, Zeroizing::new(value.to_vec()))
        .await;
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{answer:?}"
    );
    let device = device_key();
    // A pass-through use is activated only with the confirmation that shows its policy.
    let confirmation = if policy
        .uses
        .iter()
        .any(|clause| clause.class == UseClass::Mediated(MraClass::Mra4))
    {
        creator.confirm_with_grants(&device, policy, &[], now)
    } else {
        creator.confirm(&device, policy.handle, policy.generation, now)
    };
    sealed(
        custodian
            .activate(
                &creator.context(),
                policy.handle,
                &confirmation,
                &device.verifying_key(),
                &[],
            )
            .await,
    )
}

/// Import `value`, activate it, and accept the sealed message at the same custodian.
pub async fn import(
    custodian: &Custodian,
    creator: &Creator,
    policy: &UsePolicy,
    value: &[u8],
    now: Timestamp,
) -> SecretHandle {
    let payload = import_payload(custodian, creator, policy, value, now).await;
    custodian
        .accept(payload, creator.facts(IngestOrigin::Import))
        .await
        .unwrap()
}

/// An execution cell the launcher registered for the agent.
pub struct Cell {
    pub key: SigningKey,
    pub id: CellId,
    pub attestation: Vec<u8>,
    /// The cells of the later calls, where each use has one of its own.
    pub rest: Vec<Cell>,
    pub calls: std::sync::atomic::AtomicUsize,
}

impl Cell {
    /// A short-lived cell for each of up to eight calls. What an uncertified answer brings into
    /// one cell then prices nothing the next call supplies (CI-2).
    pub async fn each_use(custodian: &Custodian, now: Timestamp) -> Self {
        Self::each_of(custodian, now, 8).await
    }

    /// The same for up to `calls` calls.
    pub async fn each_of(custodian: &Custodian, now: Timestamp, calls: usize) -> Self {
        let mut first = Self::register(custodian, now).await;
        for _ in 1..calls {
            first.rest.push(Self::register(custodian, now).await);
        }
        first
    }

    /// The cell that the latest call was made from.
    pub fn latest(&self) -> &Cell {
        let calls = self.calls.load(std::sync::atomic::Ordering::SeqCst);
        match calls.checked_sub(2) {
            Some(later) if !self.rest.is_empty() => &self.rest[later],
            _ => self,
        }
    }

    /// The cell that `call` was made from.
    pub fn of(&self, call: &UseCall) -> &Cell {
        let key = call.passport.statement.cell_key;
        let mut cells = std::iter::once(self).chain(&self.rest);
        cells.find(|cell| cell.key.verifying_key() == key).unwrap()
    }

    pub async fn register(custodian: &Custodian, now: Timestamp) -> Self {
        Self::register_for(custodian, principal(AGENT), now).await
    }

    pub async fn register_for(
        custodian: &Custodian,
        principal: PrincipalId,
        now: Timestamp,
    ) -> Self {
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let (id, attestation) = custodian
            .register_cell(
                CellKind::Execution,
                principal,
                key.verifying_key(),
                now.checked_add(DurationMs::from_mins(24 * 60)).unwrap(),
                0,
            )
            .await
            .unwrap();
        Self {
            key,
            id,
            attestation,
            rest: Vec::new(),
            calls: Default::default(),
        }
    }

    /// A fresh use passport for `use_name` with `params`.
    pub fn passport(
        &self,
        handle: SecretHandleId,
        use_name: &str,
        params: &ParamMap,
        effect: UseEffect,
    ) -> Signed<UseRequest> {
        Signed::sign(
            UseRequest {
                handle,
                use_name: use_name.into(),
                parameters: rtk_codec::to_vec(params).unwrap(),
                space: space(),
                request_id: RequestId::from_bytes(random16()),
                effect,
                clause: use_name.into(),
                nonce: random32(),
                cell_key: self.key.verifying_key(),
                attestation: self.attestation.clone(),
                on_behalf_of: None,
            },
            &self.key,
        )
        .unwrap()
    }

    /// A complete `secret.use` call for this cell.
    #[allow(clippy::too_many_arguments)] // every field of the call the tests vary
    pub fn call(
        &self,
        creator: &Creator,
        policy: &UsePolicy,
        use_name: &str,
        params: &ParamMap,
        effect: UseEffect,
        content: Option<&[u8]>,
        now: Timestamp,
    ) -> UseCall {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let cell = match call.checked_sub(1) {
            Some(later) if !self.rest.is_empty() => &self.rest[later],
            _ => self,
        };
        cell.call_again(creator, policy, use_name, params, effect, content, now)
    }

    /// [`Self::call`] from this very cell, whatever it took in before.
    #[allow(clippy::too_many_arguments)] // every field of the call the tests vary
    pub fn call_again(
        &self,
        creator: &Creator,
        policy: &UsePolicy,
        use_name: &str,
        params: &ParamMap,
        effect: UseEffect,
        content: Option<&[u8]>,
        now: Timestamp,
    ) -> UseCall {
        UseCall {
            passport: self.passport(policy.handle, use_name, params, effect),
            token: creator.token(policy, &self.key.verifying_key(), now),
            facts: gate_facts(now),
            content: content.map(|c| serde_bytes::ByteBuf::from(c.to_vec())),
            register: None,
            attempt: None,
            taken_in: None,
        }
    }
}

pub fn gate_facts(now: Timestamp) -> GateFacts {
    GateFacts {
        model_reservation: None,
        caller_is_agent: true,
        enforcement: EnforcementClass::X1,
        authority_allowed: true,
        approvals_satisfied: true,
        andon_clear: true,
        revoked: vec![],
        revocation_as_of: now,
        grant: None,
        confirmed: None,
    }
}

pub fn params(entries: &[(&str, Parameter)]) -> ParamMap {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

pub fn text(value: &str) -> Parameter {
    Parameter::Text(value.into())
}

/// The output of a performed use, or a panic naming the refusal.
pub fn done(answer: &UseAnswer) -> Vec<u8> {
    match &answer.result {
        UseResult::Done { output, .. } => output.clone(),
        UseResult::Refused(outcome) => panic!("use refused: {outcome}"),
    }
}

/// The typed refusal of a use, or a panic if it was performed.
pub fn refusal(answer: &UseAnswer) -> rtk_types::Outcome {
    match &answer.result {
        UseResult::Refused(outcome) => outcome.clone(),
        UseResult::Done { .. } => panic!("use was performed"),
    }
}

/// Resolves every name to loopback (the fakes listen on 127.0.0.1).
pub struct Loopback;

impl rtk_net::Dns for Loopback {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>,
    > {
        Box::pin(async { Ok(vec!["127.0.0.1".parse().unwrap()]) })
    }
}

/// The operator's network policy admitting exactly these loopback origins, trusting `ca`.
pub fn network(
    ca: &rtk_testkit::TestCa,
    origins: &[&str],
    clock: Arc<ManualClock>,
) -> NetworkConfig {
    network_with_root(ca.cert_der(), origins, clock)
}

/// The same, from the CA certificate itself (a child process reads it from a file).
pub fn network_with_root(
    root: rustls::pki_types::CertificateDer<'static>,
    origins: &[&str],
    clock: Arc<ManualClock>,
) -> NetworkConfig {
    let mut policy = rtk_net::NetworkPolicy::default();
    for origin in origins {
        let destination = rtk_net::Destination::parse(origin).unwrap();
        policy
            .allowed_ports
            .insert((destination.protocol(), destination.port()));
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin: rtk_net::Origin::parse(origin).unwrap(),
                addresses: ["127.0.0.1".parse().unwrap()].into(),
            });
    }
    NetworkConfig {
        policy,
        dns: Arc::new(Loopback),
        roots: rtk_net::tls::TrustRoots::Private(vec![root]),
        clock,
    }
}

/// One request as a fake destination saw it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub idempotency: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A fake destination's answer.
pub enum Reply {
    Json(u16, serde_json::Value),
    Raw(u16, Vec<(&'static str, String)>, Vec<u8>),
    /// Read the request, then close the connection without answering.
    Hangup,
    /// Answer after a delay.
    Delayed(u64, Box<Reply>),
    /// Deterministic coordination for in-flight retry tests.
    Wait(Arc<tokio::sync::Notify>, Box<Reply>),
}

type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

/// An HTTPS destination on loopback with a certificate from the test CA. Dropping it stops it.
pub struct Fake {
    pub origin: String,
    /// The SPKI pin of its certificate, for the policy's destination identity.
    pub pin: [u8; 32],
    log: Arc<Mutex<Vec<Seen>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn respond(
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
    let mut response = hyper::Response::new(http_body_util::Full::new(bytes::Bytes::from(body)));
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
    for (name, value) in headers {
        response
            .headers_mut()
            .insert(name, hyper::header::HeaderValue::from_str(&value).unwrap());
    }
    response
}

async fn reply(
    reply: Reply,
) -> Result<hyper::Response<http_body_util::Full<bytes::Bytes>>, std::io::Error> {
    let mut reply = reply;
    loop {
        return match reply {
            Reply::Json(status, value) => Ok(respond(
                status,
                vec![("content-type", "application/json".into())],
                serde_json::to_vec(&value).unwrap(),
            )),
            Reply::Raw(status, headers, body) => Ok(respond(status, headers, body)),
            Reply::Hangup => Err(std::io::Error::other("hang up")),
            Reply::Delayed(ms, inner) => {
                tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                reply = *inner;
                continue;
            }
            Reply::Wait(ready, inner) => {
                ready.notified().await;
                reply = *inner;
                continue;
            }
        };
    }
}

/// The authority listing routes the built adapters declare (`[authority]` in `adapters/*.toml`).
const AUTHORITY_LISTINGS: [&str; 3] = ["/v1/keys", "/api/v1/me/tokens", "/-/npm/v1/tokens"];

impl Fake {
    pub async fn start(
        ca: &rtk_testkit::TestCa,
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let cert = ca.issue_localhost();
        let pin = rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
            .unwrap()
            .0;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let handler: Handler = Arc::new(handler);
        let task = tokio::spawn({
            let log = log.clone();
            async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    while connections.try_join_next().is_some() {}
                    let Ok((tcp, _)) = listener.accept().await else {
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let log = log.clone();
                    let handler = handler.clone();
                    connections.spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let service = hyper::service::service_fn(
                            move |request: hyper::Request<hyper::body::Incoming>| {
                                let log = log.clone();
                                let handler = handler.clone();
                                async move {
                                    let (parts, body) = request.into_parts();
                                    let body = http_body_util::BodyExt::collect(body)
                                        .await
                                        .map(|b| b.to_bytes().to_vec())
                                        .unwrap_or_default();
                                    let header = |name: &str| {
                                        parts.headers.get(name).map(|v| {
                                            String::from_utf8_lossy(v.as_bytes()).into_owned()
                                        })
                                    };
                                    let seen = Seen {
                                        method: parts.method.to_string(),
                                        path: parts
                                            .uri
                                            .path_and_query()
                                            .map(|p| p.as_str().to_owned())
                                            .unwrap_or_default(),
                                        authorization: header("authorization"),
                                        idempotency: header("idempotency-key"),
                                        headers: parts
                                            .headers
                                            .iter()
                                            .map(|(k, v)| {
                                                (
                                                    k.as_str().to_owned(),
                                                    String::from_utf8_lossy(v.as_bytes())
                                                        .into_owned(),
                                                )
                                            })
                                            .collect(),
                                        body,
                                    };
                                    let answer = handler(&seen);
                                    log.lock().unwrap().push(seen);
                                    reply(answer).await
                                }
                            },
                        );
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                            .await;
                    });
                }
            }
        });
        Self {
            origin: format!("https://localhost:{port}"),
            pin,
            log,
            task,
        }
    }

    /// Every request received so far, except the custodian's AF5 listings of the issuer
    /// authority an adapter declares enumerable (§7.11): those are custodian cleanup, never uses.
    pub fn seen(&self) -> Vec<Seen> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| {
                !(seen.method == "GET" && AUTHORITY_LISTINGS.contains(&seen.path.as_str()))
            })
            .cloned()
            .collect()
    }

    /// How many AF5 authority listings this destination answered.
    pub fn listings(&self) -> usize {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.method == "GET" && AUTHORITY_LISTINGS.contains(&seen.path.as_str()))
            .count()
    }

    /// The policy destination naming this fake and its pinned identity.
    pub fn destination(&self) -> Destination {
        Destination::Origin {
            origin: self.origin.clone(),
            identity_pin: self.pin,
        }
    }
}

/// The §4.4 key file in `dir`, created on first use: a custodian's key store that survives the
/// process, for crash tests. It is locked while open, so only one process holds it at a time.
pub fn key_file(dir: &std::path::Path) -> Arc<dyn KeyStore> {
    #[cfg(windows)]
    let dir = {
        let private = dir.join("keystore");
        rtk_crypto::private_fs::directory(&private).unwrap();
        private
    };
    let path = dir.join("custodian.key");
    let passphrase = rtk_crypto::Passphrase::new("a long and private passphrase for tests".into());
    let machine = rtk_crypto::MachineId::from_bytes(b"custodian-tests".to_vec());
    let params = rtk_crypto::Argon2Params {
        memory_kib: 64 * 1024,
        passes: 3,
        parallelism: 1,
    };
    let store = if path.exists() {
        rtk_crypto::FileKeyStore::open(&path, rtk_crypto::Unlock::Passphrase(&passphrase), &machine)
    } else {
        rtk_crypto::FileKeyStore::create(
            &path,
            rtk_crypto::Unlock::Passphrase(&passphrase),
            params,
            &machine,
        )
    };
    Arc::new(store.unwrap())
}

/// The child half of a crash test: when `RTK_CUSTODIAN_CHILD_DIR` names a prepared directory,
/// open the custodian there (its database, key file, CA and destination origin), run the
/// encoded use call, and record the answer. A failpoint configured through `RTK_FAILPOINTS`
/// aborts the process at its boundary instead.
pub async fn run_child() {
    let Ok(dir) = std::env::var("RTK_CUSTODIAN_CHILD_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let root = rustls::pki_types::CertificateDer::from(std::fs::read(dir.join("ca.der")).unwrap());
    let origin = std::fs::read_to_string(dir.join("origin")).unwrap();
    let clock = Arc::new(ManualClock::new(START));
    let mut config = child_config(&dir, clock.clone());
    config.network = Some(network_with_root(root, &[origin.as_str()], clock));
    let custodian = Custodian::open(config).await.unwrap();
    #[cfg(feature = "test-support")]
    custodian.vouch_for_recipients();
    let call: ChildCall = rtk_codec::from_slice(&std::fs::read(dir.join("call")).unwrap()).unwrap();
    let answer = match call {
        ChildCall::Generate(args) => {
            rtk_codec::to_vec(&custodian.generate(&args.0, args.1, args.2).await)
        }
        ChildCall::Use(call) => {
            #[cfg(feature = "adapter-reference")]
            if call.passport.statement.use_name == "bound:acme-http:get_order" {
                review_read(&custodian, &origin);
            }
            rtk_codec::to_vec(&custodian.use_secret(*call).await)
        }
        ChildCall::Exchange(call) => {
            let (creator, request, spec) = *call;
            rtk_codec::to_vec(&custodian.exchange(&creator, request, spec).await)
        }
        ChildCall::Relay(call) => rtk_codec::to_vec(&custodian.relay(*call).await.is_ok()),
    };
    std::fs::write(dir.join("answer"), answer.unwrap()).unwrap();
}

/// What a crash test's child process runs.
#[derive(serde::Serialize, serde::Deserialize)]
pub enum ChildCall {
    Generate(
        Box<(
            CreatorContext,
            IngestRequest,
            rtk_custodian::protocol::GenerateSpec,
        )>,
    ),
    Use(Box<UseCall>),
    Exchange(
        Box<(
            CreatorContext,
            IngestRequest,
            rtk_custodian::protocol::ExchangeSpec,
        )>,
    ),
    Relay(Box<rtk_custodian::protocol::RelayCall>),
}

/// A custodian configuration over the persistent state in `dir`, with acme-http reviewed.
pub fn child_config(dir: &std::path::Path, clock: Arc<ManualClock>) -> CustodianConfig {
    let store = StoreConfig::Sqlite(dir.join("custodian.db"));
    #[cfg(feature = "postgres")]
    let store = if let Ok(connection) = std::fs::read_to_string(dir.join("postgres-connection")) {
        let config: tokio_postgres::Config = connection.parse().unwrap();
        StoreConfig::Postgres(
            deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
                config,
                tokio_postgres::NoTls,
            ))
            .max_size(4)
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .build()
            .unwrap(),
        )
    } else {
        store
    };
    CustodianConfig {
        deployment_keys: dir
            .join("deployment")
            .exists()
            .then(|| key_file(&dir.join("deployment"))),
        verifier: None,
        store,
        key_store: key_file(dir),
        clock,
        network: None,
        compute: Arc::new(
            ComputePool::new(
                NonZeroUsize::new(2).unwrap(),
                NonZeroUsize::new(64).unwrap(),
            )
            .unwrap(),
        ),
        conformance: conformance(),
        cells: CellBackend::Unavailable,
        rng: Box::new(OsRng),
        bounds: Default::default(),
        designations: rtk_custodian::Designations::load(dir).unwrap(),
        #[cfg(feature = "test-support")]
        reviewed_adapters: [reviewed("acme-http"), reviewed("assertion-exchange")].into(),
        #[cfg(not(feature = "test-support"))]
        reviewed_adapters: Default::default(),
    }
}

/// Run `call` in a child process with `failpoint` set to crash; returns once the child died.
/// The child runs this test binary's `test_name` test.
pub async fn crash_in_child(
    dir: &std::path::Path,
    test_name: &str,
    call: &ChildCall,
    failpoint: &str,
) {
    std::fs::write(dir.join("call"), rtk_codec::to_vec(call).unwrap()).unwrap();
    let _ = std::fs::remove_file(dir.join("answer"));
    let exe = std::env::current_exe().unwrap();
    let status = tokio::process::Command::from(rtk_testkit::crash_command(exe))
        .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
        .env("RTK_CUSTODIAN_CHILD_DIR", dir)
        .env("RTK_FAILPOINTS", format!("{failpoint}=crash"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(std::time::Duration::from_secs(120), status)
        .await
        .expect("the child finishes")
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "the child must crash at {failpoint}: {stderr}"
    );
    assert!(
        stderr.contains(failpoint),
        "the child crashed at the failpoint, not elsewhere: {stderr}"
    );
    assert!(!dir.join("answer").exists());
}

/// One sequenced space message carrying a signed spend proposal as a real committed `state`
/// write, annotated by `broker` at `seq`, with its padded opening.
pub fn reserve_message(
    proposal: &Signed<rtk_secrets::sealed_register::SpendProposal>,
    broker: &SigningKey,
    seq: u64,
    now: Timestamp,
) -> rtk_custodian::protocol::ReserveProofItem {
    let device = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let request = RequestId::from_bytes(random16());
    let body = rtk_proto::SealedBody::new(
        rtk_proto::Payload::State(rtk_proto::RegisterWrite {
            register: rtk_secrets::sealed_register::register_name(proposal.statement.handle),
            value: rtk_codec::to_vec(proposal).unwrap(),
            if_seq: proposal.statement.if_seq,
        }),
        rtk_crypto::FrankingKey::from_bytes(random32()),
    );
    let (bucket, plaintext) = body.to_plaintext(&[4096, 8192]).unwrap();
    let mut header = rtk_proto::PublicHeader {
        space: space(),
        thread: rtk_types::ThreadId::from_bytes([8; 16]),
        sender_device: DeviceId::from_bytes([7; 16]),
        kind: rtk_types::Kind::State,
        op_class: rtk_types::OpClass::None,
        request_id: request,
        parent_request: None,
        ancestry_digest: rtk_proto::AncestryDigest::root(&space(), &request),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket: bucket,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake_requested: rtk_types::WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: rtk_proto::HeaderBurnClass::default(),
        retention_class: rtk_types::RetentionClass::default(),
        effect_class: None,
        idempotency_key: rtk_proto::IdempotencyKey(random16()),
        file_commitment: None,
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: rtk_proto::ChainLink::GENESIS,
    };
    header.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &header.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let header = Signed::sign(header, &device).unwrap();
    let annotation = Signed::sign(
        rtk_proto::DeliveryAnnotation {
            wake_window: None,
            readmitted: None,
            proven_parent: None,
            request_hop_limit: None,
            claim_exhausted: false,
            space: space(),
            seq: rtk_types::Seq(seq),
            generation: Generation(1),
            delivered_at: now,
            wake_granted: rtk_types::WakeLevel::None,
            header_digest: header.digest().unwrap(),
            epoch: 1,
            franking_tag: rtk_crypto::FrankingTag([0; 32]),
        },
        broker,
    )
    .unwrap();
    rtk_custodian::protocol::ReserveProofItem {
        annotation,
        body: rtk_custodian::protocol::ReserveProofBody::Message {
            header: Box::new(header),
            opening: Some(plaintext.to_vec().into()),
        },
        vouched: Vec::new(),
    }
}

#[cfg(feature = "remote-custodian")]
pub fn pin_fixture(
    client: &mut rtk_custodian::remote::RemoteClient,
    cert: &[u8],
    custodian: &Custodian,
    machine: &[u8],
) {
    let key = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::OrgRoot);
    let pair = rtk_custodian::Placement::at(
        rtk_net::tls::SpkiPin::from_certificate(cert).unwrap().0,
        custodian.identity().statement_key,
        |id| rtk_identity::HostMark::new(id, Some(machine), None),
    )
    .unwrap();
    assert!(
        rtk_custodian::Ownership::sign(pair.clone(), ["same".into(), "same".into()], &key).is_err()
    );
    let proof = rtk_custodian::Ownership::sign(pair, ["a".into(), "b".into()], &key).unwrap();
    client.pin_ownership(&proof, &key.verifying_key()).unwrap();
}

/// A complete, signed one-space feed at the fixture clock for isolated gate tests (§7.11).
#[cfg(feature = "remote-custodian")]
pub async fn fixture_feed(
    c: &Custodian,
    handle: rtk_types::SecretHandleId,
    broker: &SigningKey,
    now: Timestamp,
) {
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };

    let GateAnswer::Feed(q) = answer_gate(c, GateCall::Feed { handle }).await else {
        panic!("expected feed challenge")
    };
    let page = SignedSpace::default().page(handle, q, broker, now);
    assert_eq!(answer_gate(c, page).await, GateAnswer::Done);
}

/// Decide everything `trace` holds about uses, relays and reveals again (PRD §15.4), and return how
/// many of them were allowed and how many refused.
#[cfg(feature = "test-support")]
pub fn decided_again(trace: &rtk_env::MemorySink) -> (usize, usize) {
    let (mut allowed, mut refused) = (0, 0);
    for record in trace.take() {
        if record.machine != rtk_secrets::trace::MACHINE {
            continue;
        }
        let again =
            rtk_secrets::trace::replay(&record.input, rtk_codec::Limits::DEFAULT, record.at);
        assert!(again.unwrap() == record.decision, "{record:?}");
        // A policy is verified for one moment, and counts at no other.
        let late = record.at.saturating_add(DurationMs::from_mins(1));
        let late = rtk_secrets::trace::replay(&record.input, rtk_codec::Limits::DEFAULT, late);
        assert!(!permits(&late.unwrap()));
        match permits(&record.decision) {
            true => allowed += 1,
            false => refused += 1,
        }
    }
    (allowed, refused)
}

/// Whether an encoded decision is not a refusal. Its first part is a `Result`, which is encoded as the
/// name of its variant and what that holds.
#[cfg(feature = "test-support")]
fn permits(decision: &[u8]) -> bool {
    decision.starts_with(&rtk_codec::to_vec(&"Ok").unwrap())
}

/// What the person `approver` says yes to, with what they sign, as `edit` changes it on the way.
pub struct Yes {
    pub ask: rtk_custodian::change::SecretChangeAsk,
    pub approver: PrincipalId,
    pub expiry: Timestamp,
    pub decision: CeremonyDecision,
    pub channel: CeremonyChannel,
}
impl Yes {
    /// To `change`, as `call` makes it at `origin` under `policy`.
    pub fn to(
        change: &rtk_custodian::protocol::AuthorityChange,
        call: &UseCall,
        policy: &UsePolicy,
        origin: &str,
        now: Timestamp,
    ) -> Self {
        let expires = now.saturating_add(DurationMs::from_mins(15));
        Self {
            ask: rtk_custodian::change::SecretChangeAsk {
                handle: policy.handle,
                generation: policy.generation,
                creator: policy.creator,
                requester: principal(AGENT),
                on_behalf_of: None,
                origin: origin.into(),
                change: change.clone(),
                request: call.passport.statement.request_id,
                expires,
            },
            approver: policy.creator,
            expiry: expires,
            decision: CeremonyDecision::Confirm,
            channel: CeremonyChannel::SeparateDevice,
        }
    }
    /// Signed by `device` over the proposal that an endpoint makes of it (§6.9, §20.1).
    pub fn signed(
        self,
        device: &SigningKey,
        now: Timestamp,
    ) -> Box<rtk_custodian::change::ChangeApproval> {
        #[derive(serde::Serialize)]
        enum Decision {
            HumanApproval(rtk_proto::HumanApprovalDecision),
        }
        let args = rtk_codec::to_vec(&self.ask).unwrap();
        let scope = self.ask.scope();
        let op = "secret:change-approval";
        let approval = rtk_proto::Approval {
            space_id: space(),
            policy_generation: Generation(1),
            op_id: op.into(),
            op_digest: rtk_proto::operation_digest(op, &args).unwrap(),
            args_digest: rtk_proto::args_digest(&args).unwrap(),
            scope_digest: scope.digest().unwrap(),
            request_id: self.ask.approved_as(),
            request_generation: Generation(1),
            approver_principal: self.approver,
            decision: rtk_proto::ApprovalDecision::Approve,
            not_before: now,
            expiry: self.expiry,
        };
        let schema = "fixture.change";
        let decision = Decision::HumanApproval(rtk_proto::HumanApprovalDecision {
            approval: approval.clone(),
            schema: schema.into(),
            args,
            scope,
        });
        let proposed = (
            CeremonyClass::HumanApproval,
            rtk_codec::to_vec(&decision).unwrap(),
        );
        let confirmation = CeremonyConfirmation {
            proposal: rtk_policy::proposal_id(&rtk_codec::to_vec(&proposed).unwrap()),
            class: CeremonyClass::HumanApproval,
            decision: self.decision,
            rendered: rtk_proto::RenderedDigest(random32()),
            channel: self.channel,
            device: DeviceId::from_bytes([3; 16]),
            confirmed_at: now,
        };
        Box::new(rtk_custodian::change::ChangeApproval {
            ask: self.ask,
            approval,
            schema: schema.into(),
            confirmation: Signed::sign(confirmation, device).unwrap(),
            device_key: device.verifying_key(),
            evidence: vec![],
        })
    }
}
