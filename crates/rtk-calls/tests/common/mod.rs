#![allow(dead_code)]
use rtk_crypto::{ContentCommitment, KeyClass, SeededRng, SigningKey};
use rtk_env::{Clock, SystemClock};
use rtk_mls::*;
use rtk_proto::*;
use rtk_types::*;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

// Real MLS fixture built only through rtk-mls's public API.

type CertificateVerifier = dyn Fn(&DeviceCertificate) -> Result<(), Error>;

pub struct World {
    pub crypto: RustCrypto,
    pub profiles: ApprovedProfiles,
    pub supported: BTreeSet<CapabilityId>,
    pub now: Timestamp,
    pub recovery: SigningKey,
    pub certificates: Rc<RefCell<BTreeMap<DeviceId, Signed<DeviceCertificate>>>>,
    pub verify: Box<CertificateVerifier>,
}
impl World {
    pub fn new() -> Self {
        let now = SystemClock.now();
        let mut rng = SeededRng::from_u64(900);
        let release = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
        let record = ProfileRegistry {
            generation: Generation(1),
            suites: vec![SuiteApproval {
                suite: 1,
                published_specification: "RFC 9420".into(),
                independent_interop: "test fixture attestation".into(),
                review_record: "test-only release attestation; not production approval".into(),
            }],
        };
        let profiles = ApprovedProfiles::verify(
            &[Signed::sign(record, &release).unwrap()],
            &[release.verifying_key()],
            1,
            None,
        )
        .unwrap();
        let recovery = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
        let key = recovery.verifying_key();
        let certificates = Rc::new(RefCell::new(
            BTreeMap::<DeviceId, Signed<DeviceCertificate>>::new(),
        ));
        let saved = certificates.clone();
        let verify = Box::new(move |cert: &DeviceCertificate| {
            let store = saved.borrow();
            let signed = store.get(&cert.device).ok_or(Error::Credential)?;
            if signed.statement != *cert {
                return Err(Error::Credential);
            }
            signed.verify(&key).map_err(|_| Error::Credential)?;
            Ok(())
        });
        Self {
            crypto: RustCrypto::default(),
            profiles,
            supported: rtk_types::capabilities::all()
                .filter(|c| !c.is_withdrawn())
                .map(|c| c.capability_id())
                .collect(),
            now,
            recovery,
            certificates,
            verify,
        }
    }
    pub fn validation(&self) -> Validation<'_> {
        Validation {
            now: self.now,
            supported: &self.supported,
            profiles: &self.profiles,
            verify_certificate: &*self.verify,
        }
    }
    pub fn device(&self, n: u8) -> Device {
        self.device_for(
            n,
            PrincipalId::from_bytes([n; 16]),
            KeyCustody::PrincipalHeld,
        )
    }
    pub fn device_for(&self, n: u8, principal: PrincipalId, key_custody: KeyCustody) -> Device {
        let mut rng = SeededRng::from_u64(u64::from(n));
        let signer = DeviceSigner::generate(&mut rng).unwrap();
        let certificate = DeviceCertificate {
            device: DeviceId::from_bytes([n; 16]),
            principal,
            device_key: signer.verifying_key().unwrap(),
            client_class: ClientClass::Native,
            key_custody,
            admitted_by: Admitter::RecoverySigner(principal),
            issued_at: self.now,
        };
        self.certificates.borrow_mut().insert(
            certificate.device,
            Signed::sign(certificate.clone(), &self.recovery).unwrap(),
        );
        Device {
            signer,
            certificate,
            rng,
            store: MemoryKv::default(),
        }
    }
}
pub struct Device {
    pub signer: DeviceSigner,
    pub certificate: DeviceCertificate,
    pub rng: SeededRng,
    pub store: MemoryKv,
}
impl Device {
    pub fn header(&self, space: SpaceId) -> SignedHeader {
        let request = RequestId::from_bytes([8; 16]);
        self.signer
            .sign_statement(PublicHeader {
                space,
                thread: ThreadId::from_bytes([7; 16]),
                sender_device: self.certificate.device,
                kind: Kind::Text,
                op_class: OpClass::Inform,
                request_id: request,
                parent_request: None,
                ancestry_digest: AncestryDigest::root(&space, &request),
                hop_count: 0,
                claimed_state_change: None,
                claim_generation: Generation(0),
                size_bucket: SizeBucket(0),
                audience: Audience::ThreadSubscribers,
                wake_requested: WakeLevel::Normal,
                wake_targets: BTreeSet::new(),
                budget_claim: None,
                burn_class: HeaderBurnClass::default(),
                retention_class: RetentionClass::default(),
                effect_class: None,
                idempotency_key: IdempotencyKey([4; 16]),
                content_commitment: ContentCommitment([0; 32]),
                policy_generation: Generation(0),
                capability_ref: None,
                prev_link: ChainLink::GENESIS,
            })
            .unwrap()
    }
    pub fn create(&mut self, w: &World, space: SpaceId, policy: GroupPolicy) -> Group {
        let tx = self.store.transaction();
        let p = Provider::new(&w.crypto, &mut self.rng, &tx);
        let group = Group::create(
            &p,
            space,
            &self.signer,
            &self.certificate,
            policy,
            &w.validation(),
        )
        .unwrap();
        tx.commit();
        group
    }
    pub fn key_package(&mut self, w: &World) -> rtk_mls::KeyPackage {
        let tx = self.store.transaction();
        let p = Provider::new(&w.crypto, &mut self.rng, &tx);
        let kp = rtk_mls::KeyPackage::generate(
            &p,
            &self.signer,
            &self.certificate,
            DurationMs::from_days(1),
            &w.validation(),
        )
        .unwrap();
        tx.commit();
        kp
    }
    pub fn consent(
        &self,
        w: &World,
        kp: &rtk_mls::KeyPackage,
        space: SpaceId,
        inviter: PrincipalId,
    ) -> VerifiedJoinConsent {
        let signed = self
            .signer
            .sign_statement(JoinConsent {
                space,
                key_package_ref: kp.reference(),
                inviter_principal: inviter,
                expiry: w.now.saturating_add(DurationMs::from_hours(1)),
            })
            .unwrap();
        VerifiedJoinConsent::verify(signed, kp, space, inviter, &w.validation()).unwrap()
    }
    pub fn process_commit(
        &mut self,
        w: &World,
        group: Group,
        wire: &[u8],
        header: &SignedHeader,
        consents: &[Signed<JoinConsent>],
    ) -> CommitSummary {
        let tx = self.store.transaction();
        let p = Provider::new(&w.crypto, &mut self.rng, &tx);
        let Processed::Commit(staged) = group.process(&p, wire, header, &w.validation()).unwrap()
        else {
            panic!("expected commit")
        };
        let summary = staged.summary().clone();
        group
            .merge(&p, *staged, consents, &w.validation(), |_| Ok(()))
            .unwrap();
        tx.commit();
        summary
    }
    pub fn encrypt(&mut self, w: &World, group: Group, bytes: &[u8]) -> (SignedHeader, Vec<u8>) {
        let header = self.header(group.space());
        let tx = self.store.transaction();
        let p = Provider::new(&w.crypto, &mut self.rng, &tx);
        let msg = group
            .encrypt(&p, &self.signer, &header, bytes, &w.validation())
            .unwrap();
        tx.commit();
        (header, msg)
    }
    pub fn decrypt(
        &mut self,
        w: &World,
        group: Group,
        header: &SignedHeader,
        msg: &[u8],
    ) -> ApplicationMessage {
        let tx = self.store.transaction();
        let p = Provider::new(&w.crypto, &mut self.rng, &tx);
        let Processed::Application(app) = group.process(&p, msg, header, &w.validation()).unwrap()
        else {
            panic!("expected app")
        };
        tx.commit();
        *app
    }
    pub fn export(&mut self, w: &World, group: Group, purpose: ExporterPurpose) -> ExporterSecret {
        group
            .export_secret(
                &Provider::new(&w.crypto, &mut self.rng, &self.store),
                purpose,
                b"call or key id",
                &w.validation(),
            )
            .unwrap()
    }
    pub fn info(&mut self, w: &World, group: Group) -> GroupSnapshot {
        group
            .info(
                &Provider::new(&w.crypto, &mut self.rng, &self.store),
                &w.validation(),
            )
            .unwrap()
    }
}
pub fn space() -> SpaceId {
    SpaceId::from_bytes([42; 16])
}
pub fn invite(
    w: &World,
    group: Group,
    inviter: &mut Device,
    invitee: &mut Device,
) -> (Vec<u8>, SignedHeader, Signed<JoinConsent>) {
    let kp = invitee.key_package(w);
    let consent = invitee.consent(w, &kp, group.space(), inviter.certificate.principal);
    let header = inviter.header(group.space());
    let policy = inviter.info(w, group).policy;
    let tx = inviter.store.transaction();
    let p = Provider::new(&w.crypto, &mut inviter.rng, &tx);
    let messages = group
        .add_member(
            &p,
            &inviter.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    group
        .merge_pending(
            &p,
            &inviter.signer,
            std::slice::from_ref(&messages.consent),
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    tx.commit();
    let tx = invitee.store.transaction();
    let p = Provider::new(&w.crypto, &mut invitee.rng, &tx);
    Group::join(
        &p,
        &messages.welcome,
        &consent,
        &policy,
        &w.validation(),
        |_| Ok(()),
    )
    .unwrap();
    tx.commit();
    (messages.commit, header, messages.consent)
}

pub struct CallFixture {
    pub world: World,
    pub devices: [Device; 3],
    pub group: Group,
    pub call: rtk_calls::machine::Call,
}
#[cfg(feature = "test-support")]
impl CallFixture {
    pub fn new() -> Self {
        Self::with_mode(rtk_calls::machine::SpeakingMode::Hidden)
    }
    pub fn with_mode(mode: rtk_calls::machine::SpeakingMode) -> Self {
        use rtk_calls::{BuildGate, machine::*};
        let world = World::new();
        let mut a = world.device(1);
        let mut b = world.device(2);
        let mut c = world.device(3);
        let group = a.create(&world, space(), GroupPolicy::default());
        invite(&world, group, &mut a, &mut b);
        let (commit, header, consent) = invite(&world, group, &mut b, &mut c);
        a.process_commit(&world, group, &commit, &header, &[consent]);
        let roster = [
            a.certificate.device,
            b.certificate.device,
            c.certificate.device,
        ]
        .into();
        let auth = |device| Authority {
            device,
            start: true,
            join: true,
            administer: false,
        };
        let mut call = Call::start(
            BuildGate::for_test(),
            auth(a.certificate.device),
            StartCall {
                id: CallId([3; 16]),
                space: space(),
                roster,
                epoch: 2,
                bandwidth: Bandwidth {
                    downlink_bps: 160_000,
                    stream_bps: 80_000,
                },
                mode,
            },
        )
        .unwrap();
        for device in [&a, &b, &c] {
            call.join(
                BuildGate::for_test(),
                auth(device.certificate.device),
                SendProfile::HIDDEN_AUDIO,
            )
            .unwrap();
        }
        Self {
            world,
            devices: [a, b, c],
            group,
            call,
        }
    }
    pub fn keys(&mut self, index: usize) -> rtk_calls::keys::EpochKeys {
        let d = &mut self.devices[index];
        rtk_calls::keys::EpochKeys::derive(
            &self.call,
            &self.group,
            &Provider::new(&self.world.crypto, &mut d.rng, &d.store),
            &self.world.validation(),
            d.certificate.device,
        )
        .unwrap()
    }

    pub fn rotate(&mut self) {
        let a = &mut self.devices[0];
        let header = a.header(space());
        let tx = a.store.transaction();
        let p = Provider::new(&self.world.crypto, &mut a.rng, &tx);
        let commit = self
            .group
            .self_update(&p, &a.signer, &header, &self.world.validation())
            .unwrap();
        self.group
            .merge_pending(&p, &a.signer, &[], &self.world.validation(), |_| Ok(()))
            .unwrap();
        tx.commit();
        for device in &mut self.devices[1..] {
            device.process_commit(&self.world, self.group, &commit, &header, &[]);
        }
        self.call
            .update_roster(
                self.call.epoch() + 1,
                self.devices.iter().map(|d| d.certificate.device).collect(),
            )
            .unwrap();
    }
}
