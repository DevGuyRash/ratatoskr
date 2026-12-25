//! Cryptographically verified KT fixtures: one append-only log, exact-match proofs and witnesses.
use rtk_kt::{
    CheckpointNote, Cosignature, KtEntry, LookupIdentifier, LookupResult, MemoryStore, NoteRole,
    TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_proto::DeviceCertificate;
use rtk_sdk::{KtProof, KtTrust};
use rtk_types::{PrincipalId, Timestamp};
use std::collections::BTreeMap;

const ORIGIN: &str = "sdk.test/kt";
fn log_key() -> TransparencySigningKey {
    TransparencySigningKey::from_seed("sdk-kt-log", NoteRole::Log, &[101; 32]).unwrap()
}
fn witness(seed: u8) -> TransparencySigningKey {
    TransparencySigningKey::from_seed(format!("w{seed}"), NoteRole::Witness, &[seed; 32]).unwrap()
}
pub fn trust() -> KtTrust {
    KtTrust {
        origin: ORIGIN.into(),
        log_key: log_key().public_key(),
        vrf: VrfKey::from_secret(&[102; 32]).public_key(),
        witnesses: super::release::trust().witnesses,
    }
}
pub struct Log {
    log: TransparencyLog<MemoryStore>,
    devices: BTreeMap<PrincipalId, Vec<DeviceCertificate>>,
}
impl Log {
    pub fn new() -> Self {
        Self {
            log: TransparencyLog::open(ORIGIN, VrfKey::from_secret(&[102; 32]), MemoryStore::new())
                .unwrap(),
            devices: BTreeMap::new(),
        }
    }
    pub fn consistency(&self, old: &rtk_kt::LogHead) -> Vec<u8> {
        self.log.consistency_proof(old).unwrap()
    }
    /// The proof that `handle` is the active handle of `certificate`'s principal.
    pub fn record_handle(
        &mut self,
        certificate: DeviceCertificate,
        handle: &str,
        now: Timestamp,
    ) -> KtProof {
        let principal = certificate.principal;
        let devices = self.devices.entry(principal).or_default();
        if !devices.contains(&certificate) {
            devices.push(certificate);
        }
        let binding = rtk_kt::HandleBinding {
            handle: handle.into(),
            principal,
            status: rtk_kt::HandleStatus::Active,
            kt_position: self.log.head().size,
            forward_until: None,
        };
        self.log
            .append(
                LookupIdentifier::Handle(handle.into()),
                KtEntry {
                    principal,
                    devices: devices.clone(),
                    custodian_keys: Vec::new(),
                    credentials: Vec::new(),
                    controller_set: None,
                    attributes: vec![rtk_kt::KtAttribute::Handle(binding)],
                },
                now,
            )
            .unwrap();
        let mut checkpoint = CheckpointNote::sign(self.log.head(), &log_key()).unwrap();
        for seed in [1, 2] {
            let key = witness(seed);
            let signature = Cosignature::sign(&key, &checkpoint, now).unwrap();
            checkpoint = checkpoint
                .with_signature(signature.to_note_signature(&key.public_key()))
                .unwrap();
        }
        let LookupResult::Found(lookup) = self
            .log
            .lookup(LookupIdentifier::Handle(handle.into()))
            .unwrap()
        else {
            panic!("recorded handle");
        };
        KtProof {
            checkpoint,
            lookup: *lookup,
        }
    }
    pub fn record(&mut self, certificate: DeviceCertificate, now: Timestamp) -> KtProof {
        self.record_with_attributes(certificate, Vec::new(), now)
    }
    pub fn record_with_attributes(
        &mut self,
        certificate: DeviceCertificate,
        attributes: Vec<rtk_kt::KtAttribute>,
        now: Timestamp,
    ) -> KtProof {
        let principal = certificate.principal;
        let devices = self.devices.entry(principal).or_default();
        if !devices.contains(&certificate) {
            devices.push(certificate);
        }
        let entry = KtEntry {
            principal,
            devices: devices.clone(),
            custodian_keys: Vec::new(),
            credentials: Vec::new(),
            controller_set: None,
            attributes,
        };
        self.record_entry(entry, now)
    }
    /// The proof of `entry` as its principal's current one.
    pub fn record_entry(&mut self, entry: KtEntry, now: Timestamp) -> KtProof {
        let principal = entry.principal;
        self.log
            .append(LookupIdentifier::Principal(principal), entry, now)
            .unwrap();
        self.current(principal, now)
    }
    /// `principal`'s lookup as the log answers it `now`, witnessed again whether it grew or not.
    pub fn current(&self, principal: PrincipalId, now: Timestamp) -> KtProof {
        self.find(principal, now).expect("recorded certificate")
    }
    /// The same, if the log knows `principal`.
    pub fn find(&self, principal: PrincipalId, now: Timestamp) -> Option<KtProof> {
        let checkpoint = self.checkpoint(now);
        match self
            .log
            .lookup(LookupIdentifier::Principal(principal))
            .unwrap()
        {
            LookupResult::Found(lookup) => Some(KtProof {
                checkpoint,
                lookup: *lookup,
            }),
            _ => None,
        }
    }
    /// The log's head, as its witnesses sign it `now`.
    pub fn checkpoint(&self, now: Timestamp) -> CheckpointNote {
        let mut checkpoint = CheckpointNote::sign(self.log.head(), &log_key()).unwrap();
        for seed in [1, 2] {
            let key = witness(seed);
            let signature = Cosignature::sign(&key, &checkpoint, now).unwrap();
            checkpoint = checkpoint
                .with_signature(signature.to_note_signature(&key.public_key()))
                .unwrap();
        }
        checkpoint
    }
}
