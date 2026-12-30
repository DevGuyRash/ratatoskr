//! §4.2. Shared human and agent enrollment fixtures.
#![allow(dead_code)]
use rtk_authority::*;
use rtk_crypto::rand_core::RngCore;
use rtk_crypto::*;
use rtk_env::{Clock, ManualClock};
use rtk_identity::*;
use rtk_proto::*;
use rtk_store::{JournalApplier, JournalStore, SequencerLease};
use rtk_types::*;
use std::{num::NonZeroUsize, sync::Arc};

pub struct Fixture {
    pub root_signer: SigningKey,
    pub keys: Arc<MemoryKeyStore>,
    pub verifier_keys: Arc<MemoryKeyStore>,
    pub root: OrgRoot,
    pub config: Signed<OrgConfiguration>,
    pub operator: SigningKey,
    pub feed_reader: SigningKey,
    pub clock: Arc<ManualClock>,
    pub compute: Arc<ComputePool>,
    pub rng: SeededRng,
    pub nonce: u8,
    pub kt_seeds: (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>),
    pub controllers: std::collections::BTreeMap<PrincipalId, Vec<SigningKey>>,
    pub recovery: std::collections::BTreeMap<PrincipalId, RecoveryCode>,
}
impl Fixture {
    pub fn new() -> Self {
        Self::at(Timestamp::from_millis(1_000))
    }
    /// A fixture whose clock reads `start` when it is built, and whose org certificate runs for a
    /// year from then.
    pub fn at(start: Timestamp) -> Self {
        let mut rng = SeededRng::from_u64(19);
        let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
        let authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
        let operator = SigningKey::generate(&mut rng, KeyClass::Controller);
        let feed_reader = SigningKey::generate(&mut rng, KeyClass::Broker);
        let keys = Arc::new(MemoryKeyStore::new());
        keys.put_signing_key("authority", &authority).unwrap();
        keys.put_agreement_key(STORAGE_KEY, &X25519Secret::generate(&mut rng))
            .unwrap();
        let org = OrgId::from_bytes([1; 16]);
        let clock = Arc::new(ManualClock::new(start));
        let mut vrf_seed = zeroize::Zeroizing::new([0; 32]);
        let mut log_seed = zeroize::Zeroizing::new([0; 32]);
        rng.fill_bytes(vrf_seed.as_mut());
        rng.fill_bytes(log_seed.as_mut());
        let kt_vrf = rtk_kt::VrfKey::from_secret(&vrf_seed).public_key();
        let kt_log = rtk_kt::TransparencySigningKey::from_seed(
            "rtk.example.org/kt/1",
            rtk_kt::NoteRole::Log,
            &log_seed,
        )
        .unwrap()
        .public_key();
        let config = Signed::sign(
            OrgConfiguration {
                version: 1,
                kt_vrf,
                kt_log,
                org,
                namespace: "example.org".into(),
                operators: vec![operator.verifying_key()],
                feed_readers: vec![feed_reader.verifying_key()],
                security_owners: vec![PrincipalId::from_bytes([3; 16])],
                org_recovery_controller: SigningKey::generate(&mut rng, KeyClass::Controller)
                    .verifying_key(),
                reidentification_threshold: 1,
                authority: IdentityAuthorityKeyCertificate::sign(
                    org,
                    authority.verifying_key(),
                    clock.now(),
                    clock.now().saturating_add(DurationMs::from_days(365)),
                    &root_key,
                )
                .unwrap(),
            },
            &root_key,
        )
        .unwrap();
        Self {
            keys,
            verifier_keys: Arc::new(MemoryKeyStore::new()),
            root: OrgRoot::new(org, root_key.verifying_key()),
            root_signer: root_key,
            config,
            operator,
            feed_reader,
            clock,
            compute: Arc::new(
                ComputePool::new(
                    NonZeroUsize::new(2).unwrap(),
                    NonZeroUsize::new(32).unwrap(),
                )
                .unwrap(),
            ),
            rng,
            nonce: 0,
            kt_seeds: (vrf_seed, log_seed),
            controllers: Default::default(),
            recovery: Default::default(),
        }
    }
    pub async fn open<P: JournalApplier, J: JournalStore>(
        &self,
        p: Arc<P>,
        j: Arc<J>,
    ) -> Authority<P, J, MemoryKeyStore> {
        self.open_mode(p, j, false, None).await
    }
    pub async fn open_mode<P: JournalApplier, J: JournalStore>(
        &self,
        p: Arc<P>,
        j: Arc<J>,
        restored: bool,
        known_head: Option<rtk_store::JournalHead>,
    ) -> Authority<P, J, MemoryKeyStore> {
        let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([4; 32]));
        j.advance_generation(
            Scope::Org(self.config.statement.org),
            lease.generation,
            lease.holder,
        )
        .await
        .unwrap();
        Authority::open(
            p,
            j,
            lease,
            self.config.clone(),
            self.root.clone(),
            self.keys.clone(),
            "authority".into(),
            self.clock.clone(),
            self.compute.clone(),
            self.kt_seeds.clone(),
            restored,
            known_head,
        )
        .await
        .unwrap()
        .with_verifier_store(Some(self.verifier_keys.clone()))
        .with_separate_approval_service()
    }
    pub fn feed_request(&self, from: u64, max: usize) -> Signed<AuthorityFeedRequest> {
        Signed::sign(
            AuthorityFeedRequest {
                reader: self.feed_reader.verifying_key(),
                from,
                max,
                expiry: self
                    .clock
                    .now()
                    .saturating_add(DurationMs::from_millis(60_000)),
            },
            &self.feed_reader,
        )
        .unwrap()
    }
    pub fn command<T: serde::Serialize>(&mut self, action: T) -> Signed<OperatorCommand<T>> {
        self.nonce += 1;
        Signed::sign(
            OperatorCommand {
                org: self.config.statement.org,
                signer: self.operator.verifying_key(),
                nonce: [self.nonce; 16],
                issued_at: self.clock.now(),
                expiry: self
                    .clock
                    .now()
                    .saturating_add(DurationMs::from_millis(60_000)),
                action,
            },
            &self.operator,
        )
        .unwrap()
    }
    pub fn reidentification(
        &self,
        old: PrincipalId,
        replacement: EnrollmentPlan,
    ) -> Reidentification {
        let check = ReidentificationCheck {
            operator: self.operator.verifying_key(),
            old,
            new: replacement.principal,
            method: if replacement.kind == PrincipalKind::Human {
                ReidentificationMethod::OutOfBandHumanCheck
            } else {
                ReidentificationMethod::AgentReenrollment
            },
            checked_at: self.clock.now(),
            expiry: self.clock.now().saturating_add(DurationMs::from_hours(1)),
        };
        Reidentification {
            old,
            replacement,
            procedure_evidence: vec![Signed::sign(check, &self.operator).unwrap()],
        }
    }
    pub fn plan(&mut self, n: u8, kind: PrincipalKind) -> EnrollmentPlan {
        let controllers = (0..3)
            .map(|_| {
                KeyMaterial::Ed25519(
                    SigningKey::generate(&mut self.rng, KeyClass::Controller).verifying_key(),
                )
            })
            .collect();
        EnrollmentPlan {
            home_nonce: None,
            principal: PrincipalId::from_bytes([n; 16]),
            kind,
            controllers: (kind != PrincipalKind::Human)
                .then(|| ControllerSet::new(1, controllers, 1, 2).unwrap()),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            credential_expiry: self.clock.now().saturating_add(DurationMs::from_days(30)),
            recovery_key: None,
        }
    }
    pub async fn org_plan<P: JournalApplier, J: JournalStore>(
        &mut self,
        a: &Authority<P, J, MemoryKeyStore>,
        n: u8,
    ) -> EnrollmentPlan {
        let accountable_operator = PrincipalId::from_bytes([250; 16]);
        if a.principal(accountable_operator).await.is_err() {
            self.enroll(a, 250, PrincipalKind::Human).await;
        }
        let mut plan = self.plan(n, PrincipalKind::Agent);
        a.provision_approval_key(
            self.command(ProvisionApprovalKey {
                principal: plan.principal,
                accountable_operator,
                operator_separation: ControllerSeparation::Cc1,
                keys_on_agent_host: false,
            }),
            &mut self.rng,
        )
        .await
        .unwrap();
        plan.controllers = Some(a.org_managed_controllers(plan.principal).await.unwrap());
        plan
    }
    pub async fn enroll<P: JournalApplier, J: JournalStore>(
        &mut self,
        a: &Authority<P, J, MemoryKeyStore>,
        n: u8,
        kind: PrincipalKind,
    ) -> (EnrollmentResult, SigningKey) {
        let plan = if kind == PrincipalKind::Human {
            self.plan(n, kind)
        } else {
            Box::pin(self.org_plan(a, n)).await
        };
        let mode = if kind == PrincipalKind::Human {
            EnrollmentMode::HumanFirstDevice
        } else {
            EnrollmentMode::OrgManaged
        };
        let command = self.command(IssueTicket {
            admitting_device: None,
            plan: plan.clone(),
            mode,
            lifetime: DurationMs::from_hours(1),
        });
        let issued = a.issue_ticket(command, &mut self.rng).await.unwrap();
        let device_key = SigningKey::generate(&mut self.rng, KeyClass::Device);
        let device = DeviceId::from_bytes([n; 16]);
        let proof =
            EnrollmentProof::sign(&issued.ticket, &issued.token, device, &device_key).unwrap();
        let result = if kind == PrincipalKind::Human {
            let certificate = Signed::sign(
                DeviceCertificate {
                    device,
                    principal: plan.principal,
                    device_key: device_key.verifying_key(),
                    client_class: plan.client_class,
                    key_custody: plan.key_custody,
                    admitted_by: Admitter::Device(device),
                    issued_at: self.clock.now(),
                },
                &device_key,
            )
            .unwrap();
            let (submission, confirmation) =
                self.human_submission(&issued.ticket, certificate, &device_key, None);
            a.enroll_human(issued.token, proof, submission, confirmation)
                .await
                .unwrap()
        } else {
            a.enroll(issued.ticket.id, issued.token, proof, None)
                .await
                .unwrap()
        };
        (result, device_key)
    }
    pub fn human_submission(
        &mut self,
        ticket: &EnrollmentTicket,
        certificate: Signed<DeviceCertificate>,
        device_key: &SigningKey,
        working: Option<SigningKey>,
    ) -> (Signed<HumanEnrollment>, Signed<CeremonyConfirmation>) {
        let working =
            working.unwrap_or_else(|| SigningKey::generate(&mut self.rng, KeyClass::Controller));
        let recovery_controller = SigningKey::generate(&mut self.rng, KeyClass::Controller);
        let recovery = RecoveryCode::generate(&mut self.rng);
        let value = HumanEnrollment {
            ticket: ticket.id,
            certificate,
            working_controller: working.verifying_key(),
            recovery_controller: recovery_controller.verifying_key(),
            recovery_key: recovery.verifying_key(),
            credential_expiry: self.config.statement.authority.expiry,
        };
        let proposal = value.proposal(ticket).unwrap();
        let confirmation = Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered_digest(&proposal, &value.render()).unwrap(),
                channel: CeremonyChannel::SeparateDevice,
                device: value.certificate.statement.device,
                confirmed_at: self.clock.now(),
            },
            device_key,
        )
        .unwrap();
        let (prepared, recovery) = prepare_human_enrollment(
            proposal.principal,
            value.certificate.statement.device,
            value.working_controller,
            value.recovery_controller,
            recovery,
            &proposal,
            &confirmation,
            &device_key.verifying_key(),
            &value.render(),
        )
        .unwrap();
        assert_eq!(prepared.recovery_signer, recovery.signer_id());
        self.controllers
            .insert(proposal.principal, vec![working, recovery_controller]);
        self.recovery.insert(proposal.principal, recovery);
        (Signed::sign(value, device_key).unwrap(), confirmation)
    }
}

/// A broker-derived test session identity, independent of an enrollment target.
pub fn requester(caller: PrincipalId) -> RequesterKey {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(caller.as_bytes());
    RequesterKey::from_bytes(bytes)
}
