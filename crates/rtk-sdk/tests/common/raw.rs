//! A member device built from `rtk-mls` directly, outside the library: it joins a space through
//! the ordinary consent-gated path and can then send what a compliant endpoint never would
//! (a header that disagrees with its body), so the receivers' pipeline can be checked.

use std::collections::BTreeSet;

use rtk_crypto::{FrankingKey, SeededRng};
use rtk_mls::{DeviceSigner, Group, KeyPackage, MemoryKv, Provider, RustCrypto, Validation};
use rtk_proto::{
    Admitter, DeviceCertificate, JoinConsent, PrincipalCredential, PrincipalKind, PublicHeader,
    SealedBody, SendMessage, Signed, SignedHeader,
};
use rtk_sdk::{ChainEntry, Invitation, JoinOffer, PrincipalFacts, Welcome};
use rtk_types::{
    CapabilityId, ClientClass, DeviceId, DurationMs, KeyCustody, PrincipalId, SpaceId, Timestamp,
};

use super::Pki;

pub struct RawDevice {
    pub signer: DeviceSigner,
    pub certificate: Signed<DeviceCertificate>,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub facts: PrincipalFacts,
    kv: MemoryKv,
    rng: SeededRng,
    crypto: RustCrypto,
    pub supported: BTreeSet<CapabilityId>,
    known: Vec<DeviceCertificate>,
    kp: Option<(Vec<u8>, Signed<JoinConsent>)>,
    chain_link: rtk_proto::ChainLink,
    chain_position: u64,
}

impl RawDevice {
    pub fn new(pki: &Pki, seed: u64) -> RawDevice {
        let mut rng = SeededRng::from_u64(seed);
        let signer = DeviceSigner::generate(&mut rng).unwrap();
        let principal = PrincipalId::from_bytes([seed as u8; 16]);
        let device = DeviceId::from_bytes([seed as u8 ^ 0x5a; 16]);
        let now = pki.now();
        let certificate = signer
            .sign_statement(DeviceCertificate {
                device,
                principal,
                device_key: signer.verifying_key().unwrap(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(device),
                issued_at: now,
            })
            .unwrap();
        let credential = Signed::sign(
            PrincipalCredential {
                principal_id: principal,
                kind: PrincipalKind::Agent,
                org: pki.org,
                handle: None,
                controller_set: None,
                issued_at: Timestamp::from_millis(now.as_millis() - 1_000),
                expiry: now.saturating_add(DurationMs::from_days(30)),
            },
            &pki.authority,
        )
        .unwrap();
        let facts = PrincipalFacts {
            credential,
            authority: pki.authority_cert.clone(),
            chain: vec![ChainEntry {
                certificate: certificate.clone(),
                signer: signer.verifying_key().unwrap(),
            }],
            recovery_key: None,
            recovery_binding: None,
            recovery_changes: Vec::new(),
            kt: vec![pki.kt(certificate.statement.clone())],
            removals: Vec::new(),
            rotations: Vec::new(),
        };
        let mut supported: BTreeSet<CapabilityId> = rtk_proto::mandatory()
            .map(|def| def.capability_id())
            .collect();
        for extra in [
            rtk_types::capabilities::SPACE_CONTROLS,
            "space.direct",
            "locator",
            "register",
        ] {
            supported.insert(extra.parse().unwrap());
        }
        RawDevice {
            known: vec![certificate.statement.clone()],
            signer,
            certificate,
            principal,
            device,
            facts,
            kv: MemoryKv::default(),
            rng,
            crypto: RustCrypto::default(),
            supported,
            kp: None,
            chain_link: rtk_proto::ChainLink::GENESIS,
            chain_position: 0,
        }
    }

    /// Trust another member's certificate (as its facts say).
    pub fn know(&mut self, facts: &PrincipalFacts) {
        for entry in &facts.chain {
            self.known.push(entry.certificate.statement.clone());
        }
    }

    fn with<T>(
        &mut self,
        pki: &Pki,
        apply: impl FnOnce(
            &Provider<'_, &rtk_mls::MemoryTransaction<'_>>,
            &Validation<'_>,
            &DeviceSigner,
        ) -> T,
    ) -> T {
        let known = self.known.clone();
        let check = move |cert: &DeviceCertificate| {
            if known.contains(cert) {
                Ok(())
            } else {
                Err(rtk_mls::Error::Credential)
            }
        };
        let profiles = pki.approved();
        let supported = self.supported.clone();
        let v = Validation {
            now: pki.now(),
            supported: &supported,
            profiles: &profiles,
            verify_certificate: &check,
        };
        let tx = self.kv.transaction();
        let result = {
            let p = Provider::new(&self.crypto, &mut self.rng, &tx);
            apply(&p, &v, &self.signer)
        };
        tx.commit();
        result
    }

    /// Answer an invitation with a KeyPackage and a signed join-consent.
    pub fn offer(&mut self, pki: &Pki, invitation: Signed<Invitation>) -> JoinOffer {
        let cert = self.certificate.statement.clone();
        let (bytes, reference) = self.with(pki, |p, v, signer| {
            let kp = KeyPackage::generate(p, signer, &cert, DurationMs::from_days(1), v).unwrap();
            (kp.encode().unwrap(), kp.reference())
        });
        let consent = self
            .signer
            .sign_statement(JoinConsent {
                space: invitation.statement.space,
                key_package_ref: reference,
                inviter_principal: invitation.statement.inviter,
                expiry: pki.now().saturating_add(DurationMs::from_hours(1)),
                redemption: None,
            })
            .unwrap();
        self.kp = Some((bytes.clone(), consent.clone()));
        let permission = invitation.statement.sequencer.map(|sequencer| {
            self.signer
                .sign_statement(rtk_broker::identity_admission::JournalPermission {
                    principal: self.certificate.statement.principal,
                    org: self.facts.credential.statement.org,
                    device: self.certificate.statement.device,
                    space: consent.statement.space,
                    sequencer,
                    expires: consent.statement.expiry,
                    consent: Some(consent.clone()),
                })
                .unwrap()
        });
        JoinOffer {
            egress: None,
            permission,
            invitation,
            key_package: bytes,
            consent,
            certificate: self.certificate.clone(),
        }
    }

    /// Join through the Welcome.
    pub fn join(&mut self, pki: &Pki, welcome: &Welcome) {
        let (bytes, consent) = self.kp.clone().unwrap();
        let invitation = welcome.invitation.statement.clone();
        self.with(pki, |p, v, _| {
            let kp = KeyPackage::decode(&bytes, p, v).unwrap();
            let consent = rtk_mls::VerifiedJoinConsent::verify(
                consent,
                &kp,
                invitation.space,
                invitation.inviter,
                v,
            )
            .unwrap();
            Group::join(p, &welcome.welcome, &consent, &invitation.group, v, |_| {
                Ok(())
            })
            .unwrap();
        });
    }

    /// Sign `header` and seal `body` under the group: whatever the header claims.
    pub fn seal(
        &mut self,
        pki: &Pki,
        space: SpaceId,
        mut header: PublicHeader,
        body: &SealedBody,
    ) -> SendMessage {
        let (bucket, padded) = body.to_plaintext(&[]).unwrap();
        header.size_bucket = bucket;
        header.prev_link = self.chain_link;
        let opening = if header.retention_class.attachment_deadline().is_some() {
            body.franking_bytes().unwrap()
        } else {
            body.encode().unwrap()
        };
        header.content_commitment = rtk_crypto::commit(
            &body.franking_key,
            &header.commitment_input().unwrap(),
            &opening,
        );
        let signed: SignedHeader = self.signer.sign_statement(header).unwrap();
        self.chain_position += 1;
        self.chain_link = self.chain_link.next(self.chain_position, &signed).unwrap();
        let header_for_mls = signed.clone();
        let mls = self.with(pki, |p, v, signer| {
            Group::from_space(space)
                .encrypt(p, signer, &header_for_mls, &padded, v)
                .unwrap()
        });
        SendMessage {
            ordinary_blobs: Vec::new(),
            timed_blobs: if signed
                .statement
                .retention_class
                .attachment_deadline()
                .is_some()
            {
                body.attachments
                    .iter()
                    .filter(|a| a.expires_at.is_some())
                    .map(|a| a.sealed.ciphertext_hash)
                    .collect()
            } else {
                Vec::new()
            },
            header: signed,
            mls,
            device_generation: 1,
        }
    }

    pub fn franking(&mut self) -> FrankingKey {
        FrankingKey::generate(&mut self.rng)
    }

    /// A KeyPackage of this device.
    pub fn package(&mut self, pki: &Pki) -> Vec<u8> {
        let cert = self.certificate.statement.clone();
        self.with(pki, |p, v, signer| {
            KeyPackage::generate(p, signer, &cert, DurationMs::from_days(1), v)
                .unwrap()
                .encode()
                .unwrap()
        })
    }

    /// Sign a commit's `header` as this device's next message.
    fn next(&mut self, mut header: PublicHeader) -> SignedHeader {
        header.prev_link = self.chain_link;
        let signed = self.signer.sign_statement(header).unwrap();
        self.chain_position += 1;
        self.chain_link = self.chain_link.next(self.chain_position, &signed).unwrap();
        signed
    }

    /// A malicious member's commit that adds the device `package` is of to a locked space.
    pub fn add_against_the_lock(
        &mut self,
        pki: &Pki,
        space: SpaceId,
        header: PublicHeader,
        package: &[u8],
    ) -> SendMessage {
        let signed = self.next(header);
        let mls = self.with(pki, |p, v, signer| {
            let package = KeyPackage::decode(package, p, v).unwrap();
            Group::from_space(space)
                .add_against_the_lock(p, signer, &signed, &package, v)
                .unwrap()
        });
        SendMessage {
            ordinary_blobs: Vec::new(),
            timed_blobs: Vec::new(),
            header: signed,
            mls,
            device_generation: 1,
        }
    }

    /// A malicious member can construct an MLS-valid Remove without SDK role checks.
    pub fn remove(
        &mut self,
        pki: &Pki,
        space: SpaceId,
        header: PublicHeader,
        target: DeviceId,
    ) -> SendMessage {
        let signed = self.next(header);
        let mls = self.with(pki, |p, v, signer| {
            Group::from_space(space)
                .remove_member(p, signer, &signed, target, v)
                .unwrap()
        });
        SendMessage {
            ordinary_blobs: Vec::new(),
            timed_blobs: Vec::new(),
            header: signed,
            mls,
            device_generation: 1,
        }
    }
}
