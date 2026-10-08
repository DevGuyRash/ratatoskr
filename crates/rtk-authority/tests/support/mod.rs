#![allow(dead_code)]
pub mod pg_tls;
use rtk_authority::*;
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
    pub root: OrgRoot,
    pub config: Signed<OrgConfiguration>,
    pub operator: SigningKey,
    pub clock: Arc<ManualClock>,
    pub compute: Arc<ComputePool>,
    pub rng: SeededRng,
    pub nonce: u8,
}
impl Fixture {
    pub fn new() -> Self {
        let mut rng = SeededRng::from_u64(19);
        let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
        let authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
        let operator = SigningKey::generate(&mut rng, KeyClass::Controller);
        let keys = Arc::new(MemoryKeyStore::new());
        keys.put_signing_key("authority", &authority).unwrap();
        keys.put_agreement_key(STORAGE_KEY, &X25519Secret::generate(&mut rng))
            .unwrap();
        let org = OrgId::from_bytes([1; 16]);
        let clock = Arc::new(ManualClock::new(Timestamp::from_millis(1_000)));
        let config = Signed::sign(
            OrgConfiguration {
                version: 1,
                org,
                namespace: "example.org".into(),
                operators: vec![operator.verifying_key()],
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
            root: OrgRoot::new(org, root_key.verifying_key()),
            root_signer: root_key,
            config,
            operator,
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
        }
    }
    pub async fn open<P: JournalApplier, J: JournalStore>(
        &self,
        p: Arc<P>,
        j: Arc<J>,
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
        )
        .await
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
    pub fn plan(&mut self, n: u8, kind: PrincipalKind) -> EnrollmentPlan {
        let controllers = (0..3)
            .map(|_| {
                KeyMaterial::Ed25519(
                    SigningKey::generate(&mut self.rng, KeyClass::Controller).verifying_key(),
                )
            })
            .collect();
        EnrollmentPlan {
            principal: PrincipalId::from_bytes([n; 16]),
            kind,
            controllers: ControllerSet::new(1, controllers, 1, 2).unwrap(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            credential_expiry: self.clock.now().saturating_add(DurationMs::from_days(30)),
            recovery_key: None,
        }
    }
    pub async fn enroll<P: JournalApplier, J: JournalStore>(
        &mut self,
        a: &Authority<P, J, MemoryKeyStore>,
        n: u8,
        kind: PrincipalKind,
    ) -> (EnrollmentResult, SigningKey) {
        let plan = self.plan(n, kind);
        let mode = if kind == PrincipalKind::Human {
            EnrollmentMode::HumanFirstDevice
        } else {
            EnrollmentMode::OrgManaged
        };
        let command = self.command(IssueTicket {
            plan: plan.clone(),
            mode,
            lifetime: DurationMs::from_hours(1),
        });
        let issued = a.issue_ticket(command, &mut self.rng).await.unwrap();
        let device_key = SigningKey::generate(&mut self.rng, KeyClass::Device);
        let device = DeviceId::from_bytes([n; 16]);
        let proof =
            EnrollmentProof::sign(&issued.ticket, &issued.token, device, &device_key).unwrap();
        let cert = (kind == PrincipalKind::Human).then(|| {
            Signed::sign(
                DeviceCertificate {
                    device,
                    principal: plan.principal,
                    device_key: device_key.verifying_key(),
                    client_class: plan.client_class,
                    key_custody: plan.key_custody.clone(),
                    admitted_by: Admitter::Device(device),
                    issued_at: self.clock.now(),
                },
                &device_key,
            )
            .unwrap()
        });
        (
            a.enroll(issued.ticket.id, issued.token, proof, cert)
                .await
                .unwrap(),
            device_key,
        )
    }
}
