//! §7.6, §7.11 zero-trust table, §17.5: a custodian that stands apart from its endpoint lets a value
//! out only to a key whose owner it verified itself, from what root pinned beside it.

mod common;

use common::*;
use rtk_crypto::rand_core::OsRng;
use rtk_crypto::{KeyClass, SigningKey, X25519Public, X25519Secret};
use rtk_custodian::counter::{CounterDriver, HardwareCounter, Reading, VendorPin};
use rtk_custodian::protocol::{GenerateSpec, GrantFacts, IngestAnswer, RevealCall};
use rtk_custodian::{Custodian, KeyEvidence, KeyPins};
use rtk_identity::{IdentityAuthorityKeyCertificate, NamedDevice, OrgRoot, SettledReveal};
use rtk_kt::{
    CheckpointNote, KtEntry, LookupIdentifier, LookupResult, MemoryStore, NoteRole,
    TransparencyLog, TransparencySigningKey, VrfKey, WitnessPolicy,
};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    ControllerSet, CustodianKeyCertificate, CustodianRecipient, DeviceCertificate, IngestOrigin,
    KeyMaterial, SecretPayload, Signed,
};
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind, Destination, Reveal, UsePolicy};
use rtk_types::{
    ClientClass, CustodianClass, DeviceId, DurationMs, EffectClass, KeyCustody, MraClass, OrgId,
    Outcome, PrincipalId, SecretKind, Timestamp,
};
use zeroize::Zeroizing;

const ORIGIN: &str = "log.test/kt";

#[path = "../../rtkd-core/tests/support/passkey.rs"]
mod passkey;

fn key(class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut OsRng, class)
}

/// One device of a principal, with its custodian where it has one.
struct Device {
    id: DeviceId,
    key: SigningKey,
    custodian: Option<X25519Public>,
    conformance: Option<rtk_kt::KtAttribute>,
}
impl Device {
    fn new(n: u8, custodian: Option<X25519Public>) -> Self {
        Self {
            conformance: None,
            id: DeviceId::from_bytes([n; 16]),
            key: device_key(),
            custodian,
        }
    }
    fn certified(&self) -> Option<Signed<CustodianKeyCertificate>> {
        self.custodian.map(|custodian_key| {
            Signed::sign(
                CustodianKeyCertificate {
                    device: self.id,
                    custodian_key,
                    custodian_class: CustodianClass::Sc2,
                    issued_at: START,
                },
                &self.key,
            )
            .unwrap()
        })
    }
}

/// An org with its identity authority and its log, which the log's operator dates.
struct Org {
    second: SigningKey,
    root: SigningKey,
    id: OrgId,
    authority: SigningKey,
    log: TransparencyLog<MemoryStore>,
    log_key: TransparencySigningKey,
    operator: TransparencySigningKey,
}
impl Org {
    fn new() -> Self {
        Self {
            second: key(KeyClass::Controller),
            root: key(KeyClass::OrgRoot),
            id: OrgId::from_bytes([7; 16]),
            authority: key(KeyClass::IdentityAuthority),
            log: TransparencyLog::open(
                ORIGIN,
                VrfKey::from_secret(&[0x32; 32]),
                MemoryStore::new(),
            )
            .unwrap(),
            log_key: TransparencySigningKey::generate("log.test", NoteRole::Log, &mut OsRng)
                .unwrap(),
            operator: TransparencySigningKey::generate(
                "operator.test",
                NoteRole::Witness,
                &mut OsRng,
            )
            .unwrap(),
        }
    }

    fn pins(&self) -> KeyPins {
        let declaration = key(KeyClass::Witness);
        let operator = rtk_kt::WitnessRecord {
            name: "operator.test".into(),
            public_key: self.operator.public_key(),
            declared_operator: "operator".into(),
            declared_infrastructure: "rack".into(),
            cosigning_endpoint: "https://operator.test".into(),
            independence: rtk_kt::IndependenceStatement {
                controlling_entity: "operator".into(),
                administrators: vec!["admin".into()],
                hosting_account: "account".into(),
                state_backend: "disk".into(),
                infrastructure: vec!["rack".into()],
            },
            declaration_key: declaration.verifying_key(),
            declaration_signature: None,
        }
        .sign_declaration(&declaration)
        .unwrap();
        KeyPins {
            root: OrgRoot::new(self.id, self.root.verifying_key()),
            origin: ORIGIN.into(),
            log_key: self.log_key.public_key(),
            vrf: VrfKey::from_secret(&[0x32; 32]).public_key(),
            witnesses: WitnessPolicy::member_operated(operator).unwrap(),
        }
    }

    /// Put `principal`'s devices and its controller in force into the log.
    fn publish(
        &mut self,
        principal: PrincipalId,
        devices: &[&Device],
        controller: &SigningKey,
        now: Timestamp,
    ) {
        let decide = devices
            .iter()
            .filter(|d| d.custodian.is_none())
            .map(|d| rtk_kt::KtAttribute::DecidingDevice(d.id))
            .chain(devices.iter().filter_map(|d| d.conformance.clone()))
            .collect();
        let controllers = vec![
            KeyMaterial::Ed25519(controller.verifying_key()),
            KeyMaterial::Ed25519(self.second.verifying_key()),
        ];
        self.publish_as(principal, devices, controllers, decide, now);
    }

    /// [`Self::publish`] with these controllers and attributes.
    fn publish_as(
        &mut self,
        principal: PrincipalId,
        devices: &[&Device],
        controllers: Vec<KeyMaterial>,
        attributes: Vec<rtk_kt::KtAttribute>,
        now: Timestamp,
    ) {
        let entry = KtEntry {
            principal,
            devices: devices
                .iter()
                .map(|device| DeviceCertificate {
                    device: device.id,
                    principal,
                    device_key: device.key.verifying_key(),
                    client_class: ClientClass::Native,
                    key_custody: KeyCustody::PrincipalHeld,
                    admitted_by: Admitter::Device(device.id),
                    issued_at: START,
                })
                .collect(),
            custodian_keys: devices
                .iter()
                .filter_map(|device| device.certified())
                .map(|certificate| certificate.statement)
                .collect(),
            credentials: vec![],
            controller_set: Some(ControllerSet::new(1, controllers, 2, 1).unwrap()),
            attributes,
        };
        self.log
            .append(LookupIdentifier::Principal(principal), entry, now)
            .unwrap();
    }

    /// What the authority says of `device`, with the log's entry as it is now.
    fn names(
        &self,
        principal: PrincipalId,
        device: &Device,
        controllers: &[&SigningKey],
        now: Timestamp,
    ) -> KeyEvidence {
        let checkpoint = CheckpointNote::sign(self.log.head(), &self.log_key).unwrap();
        let dated = rtk_kt::Cosignature::sign(&self.operator, &checkpoint, now)
            .unwrap()
            .to_note_signature(&self.operator.public_key());
        let LookupResult::Found(lookup) = self
            .log
            .lookup(LookupIdentifier::Principal(principal))
            .unwrap()
        else {
            panic!("the principal is not in the log");
        };
        KeyEvidence {
            rotations: Vec::new(),
            acceptance: None,
            authority: IdentityAuthorityKeyCertificate::sign(
                self.id,
                self.authority.verifying_key(),
                START,
                START.checked_add(DurationMs::from_days(30)).unwrap(),
                &self.root,
            )
            .unwrap(),
            named: Signed::sign(
                NamedDevice {
                    kind: Some(rtk_proto::PrincipalKind::Human),
                    controller_set: lookup.entry.controller_set.clone(),
                    principal,
                    device: device.id,
                    key: device.key.verifying_key(),
                    controllers: controllers
                        .iter()
                        .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
                        .collect(),
                    custodian: device.certified(),
                    settled: vec![],
                    at: START,
                    expires: START.checked_add(DurationMs::from_days(7)).unwrap(),
                },
                &self.authority,
            )
            .unwrap(),
            checkpoint: checkpoint.with_signature(dated).unwrap(),
            lookup: *lookup,
        }
    }
}

/// A token for the person `creator` themself, held by `custodian`.
fn own_policy(creator: &Creator, custodian: X25519Public, now: Timestamp) -> UsePolicy {
    let clause = bound(
        "acme-http",
        "create_order",
        "acme",
        executable(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    let mut policy = policy(
        creator,
        custodian,
        SecretKind::Token,
        vec![clause],
        None,
        now,
    );
    policy.recipients[0].principal = creator.principal;
    policy.recipients[0].agent = false;
    policy.reveal = Reveal::Controller;
    policy
}

fn token() -> Vec<u8> {
    [
        b"acme_".as_slice(),
        data_encoding::HEXLOWER.encode(&random16()).as_bytes(),
    ]
    .concat()
}

/// A reveal of `policy` to `creator` on `device`, confirmed there and granted by `controller`.
struct Reveals<'a> {
    creator: &'a Creator,
    policy: &'a UsePolicy,
    payload: &'a SecretPayload,
    to: X25519Public,
    now: Timestamp,
}
impl Reveals<'_> {
    fn on(
        &self,
        device: DeviceId,
        key: &SigningKey,
        controller: &SigningKey,
        evidence: Option<KeyEvidence>,
    ) -> RevealCall {
        let recipient = self.policy.recipients[0].principal;
        let grant = rtk_secrets::policy::SignedGrant::sign(
            ControllerGrant {
                kind: ControllerGrantKind::Reveal,
                creator: self.creator.principal,
                handle: self.policy.handle,
                generation: self.policy.generation,
                recipient,
                destination: Destination::Executable {
                    digest: [0; 32],
                    arguments: Vec::new(),
                },
                use_name: "reveal".into(),
                expires: self.policy.expires,
                acknowledgment: "reveal".into(),
            },
            controller,
        )
        .unwrap();
        let rendered = rtk_custodian::reveal::reveal_digest(
            self.policy,
            recipient,
            device,
            &self.to,
            std::slice::from_ref(&grant),
        );
        let holder = self::key(KeyClass::Session).verifying_key();
        let mut facts = gate_facts(self.now);
        facts.caller_is_agent = false;
        RevealCall {
            handle: self.policy.handle,
            payload: self.payload.clone(),
            accept: self.creator.facts(IngestOrigin::Import),
            recipient,
            device,
            reveal_key: self.to,
            token: self.creator.token(self.policy, &holder, self.now),
            holder: holder.to_bytes(),
            facts,
            grants: vec![GrantFacts {
                grant,
                key: Some(controller.verifying_key()),
                passkey: None,
                human: true,
                separation: rtk_types::ControllerSeparation::Cc1,
                user_verified: true,
                ceremony_completed: true,
            }],
            confirmation: Signed::sign(
                CeremonyConfirmation {
                    proposal: rtk_types::ProposalId::from_bytes(random16()),
                    class: CeremonyClass::SecretReveal,
                    decision: CeremonyDecision::Confirm,
                    rendered,
                    channel: CeremonyChannel::SeparateDevice,
                    device,
                    confirmed_at: self.now,
                },
                key,
            )
            .unwrap(),
            device_key: key.verifying_key(),
            evidence: evidence.map(Box::new),
        }
    }
}

async fn refused(custodian: &Custodian, call: RevealCall) -> Outcome {
    custodian.reveal(call).await.unwrap_err().outcome
}

/// A breached endpoint names keys of its own in every way it can, and gets nothing; the person's
/// deciding device gets the value. The newest log head outlives a restart.
#[tokio::test]
async fn a_reveal_goes_only_to_the_device_its_person_decides_with() {
    let env = Env::new();
    let mut config = env.config();
    config.conformance.constructions = vec![rtk_custodian::REMOTE.into()];
    // Half of what `kt-max-staleness` allows where the deployment states nothing.
    config
        .bounds
        .set(
            rtk_types::Param::KtMaxStaleness,
            rtk_types::defaults::Value::Duration(DurationMs::from_mins(30)),
        )
        .unwrap();
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let me = creator.principal;
    let now = env.now();
    let own = custodian.identity().custodian_key;
    let policy = own_policy(&creator, own, now);
    let value = token();
    let payload = import_payload(&custodian, &creator, &policy, &value, now).await;

    let laptop = Device::new(20, Some(own));
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let shown = X25519Secret::generate(&mut OsRng);
    let reveals = Reveals {
        creator: &creator,
        policy: &policy,
        payload: &payload,
        to: shown.public_key(),
        now,
    };
    let mut org = Org::new();
    org.publish(me, &[&laptop, &phone], &controller, now);
    let good = org.names(me, &phone, &[&controller], now);
    let on_phone = |evidence| reveals.on(phone.id, &phone.key, &controller, evidence);

    // Nobody pinned an org and a log here: it can check nothing.
    assert_eq!(
        refused(&custodian, on_phone(Some(good.clone()))).await,
        Outcome::CapabilityAbsent
    );
    custodian.pin_keys(org.pins());
    assert_eq!(
        refused(&custodian, on_phone(None)).await,
        Outcome::PolicyInputStale
    );

    // The phone's evidence for another key, and the phone's identifier with another key.
    let stolen = device_key();
    assert_eq!(
        refused(
            &custodian,
            reveals.on(phone.id, &stolen, &controller, Some(good.clone()))
        )
        .await,
        Outcome::PolicyDenied
    );
    let forged = Device {
        id: phone.id,
        key: stolen.clone(),
        custodian: None,
        conformance: None,
    };
    let on_forged = |evidence| reveals.on(phone.id, &stolen, &controller, Some(evidence));
    // The log does not list it, whoever named it.
    assert_eq!(
        refused(
            &custodian,
            on_forged(org.names(me, &forged, &[&controller], now))
        )
        .await,
        Outcome::PolicyInputStale
    );
    // A log that does list it, without the org's authority.
    let mut other = Org::new();
    other.publish(me, &[&laptop, &forged], &controller, now);
    let named = other.names(me, &forged, &[&controller], now);
    assert_eq!(
        refused(
            &custodian,
            on_forged(KeyEvidence {
                authority: good.authority.clone(),
                ..named.clone()
            })
        )
        .await,
        Outcome::SignatureInvalid
    );
    custodian.reveal(on_forged(named)).await.unwrap_err();

    // The laptop itself, and another device it let in: both named and listed, neither decides.
    let planted = Device::new(21, None);
    org.publish(me, &[&laptop, &phone, &planted], &controller, now);
    for device in [&laptop, &planted] {
        assert_eq!(
            refused(
                &custodian,
                reveals.on(
                    device.id,
                    &device.key,
                    &controller,
                    Some(org.names(me, device, &[], now))
                )
            )
            .await,
            Outcome::SeparationRequired
        );
    }
    // Not even where the laptop once said it holds the controllers.
    assert_eq!(
        refused(
            &custodian,
            reveals.on(
                laptop.id,
                &laptop.key,
                &controller,
                Some(org.names(me, &laptop, &[&controller], now))
            )
        )
        .await,
        Outcome::SeparationRequired
    );
    // A grant of a key that is no controller of the person.
    let newer = org.names(me, &phone, &[&controller], now);
    assert_eq!(
        refused(
            &custodian,
            reveals.on(
                phone.id,
                &phone.key,
                &key(KeyClass::Controller),
                Some(newer.clone())
            )
        )
        .await,
        Outcome::PolicyDenied
    );

    // The log grew since the first evidence: from before the growth nothing counts any more.
    assert_eq!(
        refused(&custodian, on_phone(Some(good.clone()))).await,
        Outcome::PolicyInputStale
    );
    drop(custodian);
    env.closed().await;
    let mut config = env.config();
    config.conformance.constructions = vec![rtk_custodian::REMOTE.into()];
    let custodian = Custodian::open(config).await.unwrap();
    custodian.pin_keys(org.pins());
    assert_eq!(
        refused(&custodian, on_phone(Some(good))).await,
        Outcome::PolicyInputStale
    );

    assert_eq!(
        refused(&custodian, on_phone(Some(newer.clone()))).await,
        Outcome::CeremonyRequired
    );
    let newer = org.names(me, &phone, &[&controller, &org.second], now);
    let mut quorum = on_phone(Some(newer.clone()));
    let mut second = quorum.grants[0].clone();
    second.key = Some(org.second.verifying_key());
    second.grant =
        rtk_secrets::policy::SignedGrant::sign(second.grant.statement, &org.second).unwrap();
    quorum.grants.push(second);
    let mut confirmation = quorum.confirmation.statement;
    let signed: Vec<_> = quorum
        .grants
        .iter()
        .map(|facts| facts.grant.clone())
        .collect();
    confirmation.rendered =
        rtk_custodian::reveal::reveal_digest(&policy, me, phone.id, &shown.public_key(), &signed);
    quorum.confirmation = Signed::sign(confirmation, &phone.key).unwrap();
    #[cfg(feature = "remote-custodian")]
    let (sealed, _) = remote_reveal(&env, &custodian, quorum).await;
    #[cfg(not(feature = "remote-custodian"))]
    let (sealed, _) = custodian.reveal(quorum).await.unwrap();
    let opened = rtk_crypto::hpke_open(
        &shown,
        rtk_custodian::reveal::REVEAL_INFO,
        &rtk_custodian::reveal::reveal_aad(&policy, me, phone.id),
        &sealed.envelope,
    )
    .unwrap();
    assert_eq!(opened.as_slice(), value.as_slice());

    // §12.9: one key is enough once the authority says that nobody objected to exactly this reveal.
    let alone = |decision, at| {
        let mut evidence = newer.clone();
        let mut named = evidence.named.statement.clone();
        named.settled = vec![SettledReveal { decision, at }];
        evidence.named = Signed::sign(named, &org.authority).unwrap();
        on_phone(Some(evidence))
    };
    let decision = on_phone(None).confirmation.statement.rendered.0;
    let later = now.saturating_add(DurationMs::from_secs(1));
    for (decision, at) in [([9; 32], now), (decision, later)] {
        assert_eq!(
            refused(&custodian, alone(decision, at)).await,
            Outcome::CeremonyRequired
        );
    }
    let (sealed, _) = custodian.reveal(alone(decision, now)).await.unwrap();
    let opened = rtk_crypto::hpke_open(
        &shown,
        rtk_custodian::reveal::REVEAL_INFO,
        &rtk_custodian::reveal::reveal_aad(&policy, me, phone.id),
        &sealed.envelope,
    )
    .unwrap();
    assert_eq!(opened.as_slice(), value.as_slice());

    // The device now serves agents. The same certificate, controllers
    // and unexpired authority name do not make it a deciding device.
    let mut changed = newer.lookup.entry.clone();
    changed.attributes.clear();
    org.log
        .append(LookupIdentifier::Principal(me), changed, now)
        .unwrap();
    let mut current = org.names(me, &phone, &[&controller], now);
    current.named = newer.named.clone();
    assert_eq!(
        refused(&custodian, on_phone(Some(current))).await,
        Outcome::SeparationRequired
    );

    // The person moved their controllers: the old name still stands, and counts for nothing.
    let replaced = key(KeyClass::Controller);
    org.publish(me, &[&laptop, &phone, &planted], &replaced, now);
    let old_name = org.names(me, &phone, &[&controller], now);
    assert_eq!(
        refused(&custodian, on_phone(Some(old_name))).await,
        Outcome::PolicyInputStale
    );

    // A log head nobody dated for longer than this custodian's `kt-max-staleness`.
    let newer = org.names(me, &phone, &[&replaced], now);
    let on_phone = |evidence| reveals.on(phone.id, &phone.key, &replaced, evidence);
    env.clock.advance(DurationMs::from_mins(31));
    assert_eq!(
        refused(&custodian, on_phone(Some(newer))).await,
        Outcome::PolicyInputStale
    );
}

/// An imported value goes to the custodian of another device only once its person confirmed exactly
/// that on the device they decide with, and the org and the log say whose custodian it is.
#[tokio::test]
async fn an_import_is_sealed_to_another_custodian_only_by_name() {
    let (here, there) = (Env::new(), Env::new());
    let custodian = here.open().await;
    let target = there.open().await.identity().custodian_key;
    let creator = Creator::new(1);
    let me = creator.principal;
    let now = here.now();
    let laptop = Device::new(20, Some(custodian.identity().custodian_key));
    let desktop = Device::new(22, Some(target));
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let mut org = Org::new();
    org.publish(me, &[&laptop, &desktop, &phone], &controller, now);

    let mut policy = own_policy(&creator, target, now);
    policy.recipients[0].device = Some(desktop.id);
    let value = token();
    let request = |origin, len| {
        let mut request = creator.request(&policy, origin, target, len, now);
        request.recipients = vec![CustodianRecipient {
            principal: me,
            device: desktop.id,
            custodian_key: target,
        }];
        request
    };
    let put = async || {
        custodian
            .put(
                &creator.context(),
                request(IngestOrigin::ImportFromDevice, value.len()),
                Zeroizing::new(value.clone()),
            )
            .await
    };
    assert_eq!(
        put().await,
        IngestAnswer::Refused(Outcome::CapabilityAbsent)
    );
    custodian.pin_keys(org.pins());
    // A value made here would leave before anybody confirmed whom it goes to.
    let made = custodian
        .generate(
            &creator.context(),
            request(IngestOrigin::Generate, 0),
            GenerateSpec::Token { bytes: 32 },
        )
        .await;
    assert_eq!(made, IngestAnswer::Refused(Outcome::CeremonyRequired));
    assert!(matches!(
        put().await,
        IngestAnswer::PendingActivation { .. }
    ));

    let whole = creator.confirm_with_grants(&phone.key, &policy, &[], now);
    let activate = async |confirmation: &Signed<CeremonyConfirmation>, evidence: &[KeyEvidence]| {
        custodian
            .activate_named(
                &creator.context(),
                policy.handle,
                confirmation,
                &phone.key.verifying_key(),
                &[],
                evidence,
            )
            .await
    };
    let by_phone = org.names(me, &phone, &[&controller], now);
    let to_desktop = org.names(me, &desktop, &[], now);
    // The endpoint's own custodian under the desktop's name.
    let swapped = org.names(
        me,
        &Device {
            conformance: None,
            id: desktop.id,
            key: desktop.key.clone(),
            custodian: Some(X25519Secret::generate(&mut OsRng).public_key()),
        },
        &[],
        now,
    );
    // The carrier can explain a missing publication before asking the
    // custodian, but must not treat a different signer or device as lag.
    let root = org.pins().root;
    let missing = swapped
        .check_publication(&root, me, desktop.id, now)
        .unwrap_err();
    assert_eq!(missing.outcome, Outcome::PolicyInputStale);
    assert!(missing.reason.contains("custodian"));
    for (principal, id) in [(me, laptop.id), (principal(66), desktop.id)] {
        assert_eq!(
            swapped
                .check_publication(&root, principal, id, now)
                .unwrap_err()
                .outcome,
            Outcome::PolicyDenied
        );
    }
    let mut wrong = swapped.clone();
    wrong.named = Signed::sign(wrong.named.statement, &key(KeyClass::IdentityAuthority)).unwrap();
    assert_eq!(
        wrong
            .check_publication(&root, me, desktop.id, now)
            .unwrap_err()
            .outcome,
        Outcome::PolicyDenied
    );
    to_desktop
        .check_publication(&root, me, desktop.id, now)
        .unwrap();
    let both = [by_phone.clone(), to_desktop.clone()];
    let mut different = policy.clone();
    different.recipients[0].device = Some(laptop.id);
    let other = creator.confirm_with_grants(&phone.key, &different, &[], now);
    assert_eq!(
        activate(&other, &both).await,
        IngestAnswer::Refused(Outcome::CeremonyRequired)
    );
    // The bare confirmation does not show whom it goes to.
    let bare = creator.confirm(&phone.key, policy.handle, policy.generation, now);
    assert_eq!(
        activate(&bare, &both).await,
        IngestAnswer::Refused(Outcome::CeremonyRequired)
    );
    for missing in [
        vec![],
        vec![by_phone.clone()],
        vec![to_desktop.clone()],
        vec![by_phone.clone(), swapped],
    ] {
        assert_eq!(
            activate(&whole, &missing).await,
            IngestAnswer::Refused(Outcome::PolicyInputStale)
        );
    }
    // A device the agents reach confirms nothing.
    let reached = org.names(me, &phone, &[], now);
    assert_eq!(
        activate(&whole, &[reached, to_desktop]).await,
        IngestAnswer::Refused(Outcome::SeparationRequired)
    );
    let mut bridge = both.clone();
    let mut service = bridge[1].named.statement.clone();
    service.kind = Some(rtk_proto::PrincipalKind::Service);
    bridge[1].named = Signed::sign(service, &org.authority).unwrap();
    assert_eq!(
        activate(&whole, &bridge).await,
        IngestAnswer::Refused(Outcome::UnsupportedForRecipient)
    );
    // The same device certifies a successor after the person saw the original key.
    let successor = X25519Secret::generate(&mut OsRng).public_key();
    let mut desktop = desktop;
    desktop.custodian = Some(successor);
    org.publish(me, &[&laptop, &desktop, &phone], &controller, now);
    let current = || {
        [
            org.names(me, &phone, &[&controller], now),
            org.names(me, &desktop, &[], now),
        ]
    };
    assert_eq!(
        activate(&whole, &current()).await,
        IngestAnswer::Refused(Outcome::PolicyInputStale)
    );
    let mut changed = current()[1].lookup.entry.clone();
    changed
        .attributes
        .push(rtk_kt::KtAttribute::CustodianConformance {
            custodian_key: successor,
            statement_key: desktop.key.verifying_key(),
            earlier: vec![target],
            digest: [7; 32],
        });
    org.log
        .append(LookupIdentifier::Principal(me), changed, now)
        .unwrap();
    let after = [
        org.names(me, &phone, &[&controller], now),
        org.names(me, &desktop, &[], now),
    ];
    let payload = sealed(activate(&whole, &after).await);
    assert_eq!(payload.envelopes.len(), 1);
    assert_eq!(payload.envelopes[0].custodian_key, successor);
    assert_eq!(payload.envelopes[0].device, desktop.id);
    // Now the desk rotates again while the sealed copy is in flight. No new
    // confirmation, generation, grant, or transfer can be issued by this call.
    let id = payload.envelopes[0].delivery_id().unwrap();
    custodian
        .finish_import(policy.handle, policy.generation)
        .await
        .unwrap();
    let next = X25519Secret::generate(&mut OsRng).public_key();
    desktop.custodian = Some(next);
    org.publish(me, &[&laptop, &desktop, &phone], &controller, now);
    let proof = org.names(me, &desktop, &[], now);
    assert_eq!(
        custodian
            .redeliver(id, next, Some(&proof))
            .await
            .unwrap_err()
            .outcome,
        Outcome::PolicyInputStale
    );
    let mut entry = proof.lookup.entry;
    entry
        .attributes
        .push(rtk_kt::KtAttribute::CustodianConformance {
            custodian_key: next,
            statement_key: desktop.key.verifying_key(),
            earlier: vec![target, successor],
            digest: [8; 32],
        });
    org.log
        .append(LookupIdentifier::Principal(me), entry, now)
        .unwrap();
    let proof = org.names(me, &desktop, &[], now);
    for _ in 0..2 {
        let copy = custodian.redeliver(id, next, Some(&proof)).await.unwrap();
        assert_eq!(copy.device, desktop.id);
        assert_eq!(copy.custodian_key, next);
    }
    let receipt = rtk_proto::SecretReceipt {
        delivery: id,
        principal: me,
        device: desktop.id,
    };
    assert!(
        custodian
            .delivered(
                &Signed::sign(receipt.clone(), &phone.key).unwrap(),
                Some(&proof)
            )
            .await
            .is_err()
    );
    custodian.redeliver(id, next, Some(&proof)).await.unwrap();
    custodian
        .delivered(&Signed::sign(receipt, &desktop.key).unwrap(), Some(&proof))
        .await
        .unwrap();
    assert_eq!(
        custodian
            .redeliver(id, next, Some(&proof))
            .await
            .unwrap_err()
            .outcome,
        Outcome::NotFound
    );
    custodian
        .retire(policy.handle, policy.generation)
        .await
        .unwrap();
    assert_eq!(
        custodian
            .redeliver(id, next, Some(&proof))
            .await
            .unwrap_err()
            .outcome,
        Outcome::NotFound
    );
}

/// The policy the person confirms says the value is theirs, and the request beside it names another
/// member, whose genuine custodian it is.
#[tokio::test]
async fn a_custodian_confirmed_as_ones_own_is_not_somebody_elses() {
    let (here, there) = (Env::new(), Env::new());
    let custodian = here.open().await;
    let target = there.open().await.identity().custodian_key;
    let creator = Creator::new(1);
    let me = creator.principal;
    let mallory = principal(66);
    let now = here.now();
    let laptop = Device::new(20, Some(custodian.identity().custodian_key));
    let phone = Device::new(3, None);
    let theirs = Device::new(67, Some(target));
    let controller = key(KeyClass::Controller);
    let mut org = Org::new();
    org.publish(me, &[&laptop, &phone], &controller, now);
    org.publish(mallory, &[&theirs], &key(KeyClass::Controller), now);
    custodian.pin_keys(org.pins());

    let policy = own_policy(&creator, target, now);
    let value = token();
    let mut request = creator.request(
        &policy,
        IngestOrigin::ImportFromDevice,
        target,
        value.len(),
        now,
    );
    request.recipients = vec![CustodianRecipient {
        principal: mallory,
        device: theirs.id,
        custodian_key: target,
    }];
    assert!(matches!(
        custodian
            .put(&creator.context(), request, Zeroizing::new(value))
            .await,
        IngestAnswer::PendingActivation { .. }
    ));
    let answer = custodian
        .activate_named(
            &creator.context(),
            policy.handle,
            &creator.confirm_with_grants(&phone.key, &policy, &[], now),
            &phone.key.verifying_key(),
            &[],
            &[
                org.names(me, &phone, &[&controller], now),
                org.names(mallory, &theirs, &[], now),
            ],
        )
        .await;
    assert_eq!(answer, IngestAnswer::Refused(Outcome::PolicyDenied));
}

/// §17.5. The same device evidence must survive the actual remote gate codec.
#[cfg(feature = "remote-custodian")]
async fn remote_reveal(
    env: &Env,
    custodian: &Custodian,
    call: RevealCall,
) -> (
    rtk_proto::SecretEnvelope,
    Signed<rtk_custodian::UseLedgerEntry>,
) {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let broker = key(KeyClass::Broker);
    custodian.pin_feed(broker.verifying_key()).unwrap();
    let (client, stop, task) = remote_pair(env, custodian).await;
    let published = Some(custodian.statement().unwrap().statement.digest().unwrap());
    let mut missing = call.clone();
    missing.evidence = None;
    let (answer, seen) = client
        .call(GateCall::Reveal(Box::new(missing)), published)
        .await
        .unwrap();
    assert!(seen.checks_keys);
    assert_eq!(answer, GateAnswer::Refused(Outcome::PolicyInputStale));
    let (stale, _) = client
        .call(GateCall::Reveal(Box::new(call.clone())), published)
        .await
        .unwrap();
    assert_eq!(stale, GateAnswer::Refused(Outcome::PolicyInputStale));
    fixture_feed(custodian, call.handle, &broker, env.now()).await;
    let (answer, _) = client
        .call(GateCall::Reveal(Box::new(call)), published)
        .await
        .unwrap();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let GateAnswer::Revealed { envelope, ledger } = answer else {
        panic!("expected a sealed reveal")
    };
    (envelope, ledger)
}

/// A share needs the named recipient's own answer to this offer (§7.11, §12.9).
#[tokio::test]
async fn import_to_another_principal_requires_its_devices_signed_consent() {
    share(false).await;
}
#[tokio::test]
async fn partner_consent_uses_its_own_log_and_cannot_name_the_certifier() {
    share(true).await;
}
async fn share(across: bool) {
    let env = Env::new();
    let now = env.now();
    // Half of what `consent-freshness` allows where the deployment states nothing (§3.9).
    let mut config = env.config();
    config
        .bounds
        .set(
            rtk_types::Param::ConsentFreshness,
            rtk_types::defaults::Value::Duration(DurationMs::from_mins(30)),
        )
        .unwrap();
    // A third of what `kt-max-staleness` allows.
    config
        .bounds
        .set(
            rtk_types::Param::KtMaxStaleness,
            rtk_types::defaults::Value::Duration(DurationMs::from_mins(20)),
        )
        .unwrap();
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let other = principal(66);
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let target = X25519Secret::generate(&mut OsRng).public_key();
    let desk = Device::new(67, Some(target));
    let mut org = Org::new();
    org.publish(creator.principal, &[&phone], &controller, now);
    custodian.pin_keys(org.pins());
    let mut partner = Org::new();
    partner.id = OrgId::from_bytes([8; 16]);
    if across {
        let other_device = Device::new(68, Some(custodian.identity().custodian_key));
        partner.publish(
            other,
            &[&desk, &other_device],
            &key(KeyClass::Controller),
            now,
        );
        custodian
            .pin_feed(key(KeyClass::Broker).verifying_key())
            .unwrap();
        custodian
            .pin_partners(
                org.id,
                vec![(key(KeyClass::Broker).verifying_key(), partner.pins())],
            )
            .unwrap();
        assert!(
            custodian
                .provision_named_device(&partner.names(other, &other_device, &[], now), &[])
                .await
                .is_err()
        );
    } else {
        org.publish(other, &[&desk], &key(KeyClass::Controller), now);
    }
    let mut policy = own_policy(&creator, target, now);
    policy.recipients[0].principal = other;
    policy.recipients[0].device = Some(desk.id);
    let value = token();
    let mut request = creator.request(
        &policy,
        IngestOrigin::ImportFromDevice,
        target,
        value.len(),
        now,
    );
    request.recipients = vec![CustodianRecipient {
        principal: other,
        device: desk.id,
        custodian_key: target,
    }];
    let consent = rtk_proto::SecretAcceptance {
        sender: creator.principal,
        custodian_key: Some(target),
        creator: creator.principal,
        recipient: other,
        device: desk.id,
        space: request.space,
        handle: policy.handle,
        generation: policy.generation,
        uses: policy
            .uses
            .iter()
            .map(|u| (u.name.clone(), u.class))
            .collect(),
        at: now,
    };
    assert!(matches!(
        custodian
            .put(&creator.context(), request, Zeroizing::new(value))
            .await,
        IngestAnswer::PendingActivation { .. }
    ));
    let signed = creator.confirm_with_grants(&phone.key, &policy, &[], now);
    let activate_at = async |acceptance, logged| {
        let mut recipient = (if across { &partner } else { &org }).names(other, &desk, &[], logged);
        recipient.acceptance = acceptance;
        custodian
            .activate_named(
                &creator.context(),
                policy.handle,
                &signed,
                &phone.key.verifying_key(),
                &[],
                &[
                    org.names(creator.principal, &phone, &[&controller], logged),
                    recipient,
                ],
            )
            .await
    };
    let activate = async |acceptance| activate_at(acceptance, now).await;
    // The log's word was signed 25 minutes ago.
    let logged = now.checked_sub(DurationMs::from_mins(25)).unwrap();
    let accepted = Signed::sign(consent.clone(), &desk.key).unwrap();
    assert_eq!(
        activate_at(Some(accepted), logged).await,
        IngestAnswer::Refused(Outcome::PolicyInputStale)
    );
    assert_eq!(
        activate(None).await,
        IngestAnswer::Refused(Outcome::PolicyInputStale)
    );
    let mut old = consent.clone();
    old.at = now.checked_sub(DurationMs::from_mins(40)).unwrap();
    assert_eq!(
        activate(Some(Signed::sign(old, &desk.key).unwrap())).await,
        IngestAnswer::Refused(Outcome::PolicyInputStale)
    );
    let mut wrong_key = consent.clone();
    wrong_key.custodian_key = Some(custodian.identity().custodian_key);
    let mut different = consent.clone();
    different.uses.clear();
    for proof in [
        Signed::sign(different, &desk.key).unwrap(),
        Signed::sign(wrong_key, &desk.key).unwrap(),
        Signed::sign(consent.clone(), &phone.key).unwrap(),
    ] {
        assert_eq!(
            activate(Some(proof)).await,
            IngestAnswer::Refused(Outcome::DeclinedByRecipientPolicy)
        );
    }
    let payload = sealed(activate(Some(Signed::sign(consent, &desk.key).unwrap())).await);
    assert_eq!(payload.envelopes[0].device, desk.id);
}

#[cfg(feature = "remote-custodian")]
async fn remote_pair(
    env: &Env,
    custodian: &Custodian,
) -> (
    rtk_custodian::remote::RemoteClient,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<rtk_custodian::Result<()>>,
) {
    use rtk_custodian::remote::{RemoteClient, serve_remote};
    use rtk_net::tls::{SpkiPin, SpkiPins, TlsIdentity, TrustRoots};
    let ca = rtk_testkit::TestCa::new();
    let server = ca.issue_localhost();
    let gate = ca.issue_client("gate.test");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let (stop, done) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(serve_remote(
        custodian.clone(),
        listener,
        TlsIdentity::from_pkcs8(
            server.chain(),
            Zeroizing::new(server.key_der().secret_der().to_vec()),
        )
        .unwrap(),
        TrustRoots::Private(vec![ca.cert_der()]),
        vec![SpkiPin::from_certificate(&gate.chain()[0]).unwrap()],
        |name| rtk_identity::HostMark::new(name, Some(b"custody"), None),
        async {
            let _ = done.await;
        },
    ));
    let mut client = RemoteClient::new(
        network(&ca, &[&url], env.clock.clone()),
        &url,
        &TlsIdentity::from_pkcs8(
            gate.chain(),
            Zeroizing::new(gate.key_der().secret_der().to_vec()),
        )
        .unwrap(),
        SpkiPins::new(
            SpkiPin::from_certificate(&server.chain()[0]).unwrap(),
            vec![SpkiPin([18; 32])],
        )
        .unwrap(),
        custodian.identity(),
        |name| rtk_identity::HostMark::new(name, Some(b"endpoint"), None),
    )
    .unwrap();
    pin_fixture(&mut client, &gate.chain()[0], custodian, b"custody");
    (client, stop, task)
}

#[cfg(feature = "remote-custodian")]
#[tokio::test]
async fn only_the_logged_certifier_rotates_and_the_old_publication_stops_working() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let env = Env::new();
    let mut config = env.config();
    config.conformance.constructions = vec![rtk_custodian::REMOTE.into()];
    let custodian = Custodian::open(config).await.unwrap();
    let old = custodian.identity().custodian_key;
    let device = Device::new(20, Some(old));
    let principal = principal(20);
    let mut org = Org::new();
    org.publish(principal, &[&device], &key(KeyClass::Controller), env.now());
    custodian.pin_keys(org.pins());
    let evidence = org.names(principal, &device, &[], env.now());
    let (client, stop, task) = remote_pair(&env, &custodian).await;
    let published = Some(custodian.statement().unwrap().statement.digest().unwrap());
    let ask = |rotation| GateCall::RotateCustodian {
        evidence: Box::new(evidence.clone()),
        rotations: vec![],
        rotation,
    };
    let (GateAnswer::NextCustodianKey(next), _) = client.call(ask(None), published).await.unwrap()
    else {
        panic!("missing proposal")
    };
    let rotate = |key: &SigningKey| {
        let certificate = |custodian_key| {
            Signed::sign(
                CustodianKeyCertificate {
                    device: device.id,
                    custodian_key,
                    custodian_class: CustodianClass::Sc1,
                    issued_at: env.now(),
                },
                key,
            )
            .unwrap()
        };
        ask(Some(Box::new(rtk_custodian::KeyRotation {
            unopened: Vec::new(),
            old: certificate(old),
            new: certificate(next),
            device_key: key.verifying_key(),
        })))
    };
    assert!(matches!(
        client
            .call(rotate(&device_key()), published)
            .await
            .unwrap()
            .0,
        GateAnswer::Refused(_)
    ));
    assert_eq!(custodian.identity().custodian_key, old);
    assert_eq!(
        client.call(rotate(&device.key), published).await.unwrap().0,
        GateAnswer::Done
    );
    let (answer, seen) = client.call(ask(None), published).await.unwrap();
    assert_eq!(
        answer,
        GateAnswer::Refused(Outcome::UnsupportedForRecipient)
    );
    assert_eq!(seen.identity.custodian_key, next);
    assert_eq!(seen.identity.earlier, vec![old]);
    assert_ne!(seen.accepted_digest().ok(), published);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_recipients_reveal_is_sealed_to_their_phone_and_recorded_for_the_giver() {
    let env = Env::new();
    let now = env.now();
    let mut config = env.config();
    config.conformance.constructions = vec![rtk_custodian::REMOTE.into()];
    let custodian = Custodian::open(config).await.unwrap();
    let giver = Creator::new(1);
    let recipient = Creator::new(AGENT);
    let me = recipient.principal;
    let own = custodian.identity().custodian_key;
    let mut policy = own_policy(&giver, own, now);
    policy.recipients[0].principal = me;
    let value = token();
    let payload = import_payload(&custodian, &giver, &policy, &value, now).await;
    let laptop = Device::new(AGENT, Some(own));
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let shown = X25519Secret::generate(&mut OsRng);
    let mut org = Org::new();
    org.publish(me, &[&laptop, &phone], &controller, now);
    custodian.pin_keys(org.pins());
    let evidence = org.names(me, &phone, &[&controller, &org.second], now);
    let mut call = Reveals {
        creator: &giver,
        policy: &policy,
        payload: &payload,
        to: shown.public_key(),
        now,
    }
    .on(phone.id, &phone.key, &controller, Some(evidence));
    call.accept.recipient_root = Some(recipient.root);
    call.token = rtk_secrets::policy::PolicyCredential::mint_received(
        policy.clone(),
        me,
        &recipient.issuer,
        call.holder,
        now,
        policy
            .expires
            .min(now.saturating_add(DurationMs::from_mins(30))),
        &mut OsRng,
    )
    .unwrap()
    .token()
    .to_bytes();
    assert_eq!(
        refused(&custodian, call.clone()).await,
        Outcome::CeremonyRequired
    );
    let mut second = call.grants[0].clone();
    second.key = Some(org.second.verifying_key());
    second.grant =
        rtk_secrets::policy::SignedGrant::sign(second.grant.statement, &org.second).unwrap();
    call.grants.push(second);
    let grants: Vec<_> = call.grants.iter().map(|g| g.grant.clone()).collect();
    let mut confirmation = call.confirmation.statement;
    confirmation.rendered =
        rtk_custodian::reveal::reveal_digest(&policy, me, phone.id, &shown.public_key(), &grants);
    call.confirmation = Signed::sign(confirmation, &phone.key).unwrap();
    #[cfg(feature = "remote-custodian")]
    let (sealed, ledger) = remote_reveal(&env, &custodian, call).await;
    #[cfg(not(feature = "remote-custodian"))]
    let (sealed, ledger) = custodian.reveal(call).await.unwrap();
    assert_eq!(ledger.statement.readers, [me, giver.principal].into());
    let opened = rtk_crypto::hpke_open(
        &shown,
        rtk_custodian::reveal::REVEAL_INFO,
        &rtk_custodian::reveal::reveal_aad(&policy, me, phone.id),
        &sealed.envelope,
    )
    .unwrap();
    assert_eq!(opened.as_slice(), value.as_slice());
}

#[tokio::test]
async fn generation_for_another_device_requires_the_exact_activation() {
    let env = Env::new();
    let now = env.now();
    let home = env.open().await;
    let creator = Creator::new(1);
    let me = creator.principal;
    let target = X25519Secret::generate(&mut OsRng).public_key();
    let desk = Device::new(20, Some(target));
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let mut org = Org::new();
    org.publish(me, &[&desk, &phone], &controller, now);
    home.pin_keys(org.pins());
    let mut policy = own_policy(&creator, target, now);
    policy.recipients[0].device = Some(desk.id);
    let mut request = creator.request(&policy, IngestOrigin::Generate, target, 0, now);
    request.recipients = vec![CustodianRecipient {
        principal: me,
        device: desk.id,
        custodian_key: target,
    }];
    let generate = async |shown: &UsePolicy| {
        let mut signed = creator
            .confirm_with_grants(&phone.key, shown, &[], now)
            .statement;
        signed.class = CeremonyClass::SecretActivation;
        let authorization = rtk_custodian::ingest::CreationApproval {
            confirmation: Signed::sign(signed, &phone.key).unwrap(),
            device_key: phone.key.verifying_key(),
            grants: vec![],
            delivery: rtk_custodian::ingest::Delivery {
                named: vec![
                    org.names(me, &phone, &[&controller], now),
                    org.names(me, &desk, &[], now),
                ],
                local: vec![],
            },
        };
        home.generate_confirmed(
            &creator.context(),
            request.clone(),
            GenerateSpec::Token { bytes: 32 },
            Some(&authorization),
        )
        .await
    };
    let mut different = policy.clone();
    different.recipients[0].device = Some(phone.id);
    assert_eq!(
        generate(&different).await,
        IngestAnswer::Refused(Outcome::CeremonyRequired)
    );
    let payload = sealed(generate(&policy).await);
    assert_eq!(payload.envelopes.len(), 1);
    assert_eq!(payload.envelopes[0].custodian_key, target);
}

/// A stored delivery with an explicit server and a challenge already out (§7.6).
#[tokio::test]
async fn a_saved_feed_follows_only_a_continuous_chain_to_the_installed_server() {
    use rtk_broker::{BrokerKeys, KT_KEY_NAME};
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };
    let env = Env::new();
    let dir = tempfile::tempdir().unwrap();
    let load = || BrokerKeys::load_or_create(dir.path(), KT_KEY_NAME).unwrap();
    let original = load();
    let creator = Creator::new(1);
    let holder = env.open().await;
    holder.pin_feed(original.verifying_key()).unwrap();
    let policy = own_policy(&creator, holder.identity().custodian_key, env.now());
    let payload = import_payload(&holder, &creator, &policy, &token(), env.now()).await;
    let mut facts = creator.facts(IngestOrigin::Import);
    facts.sequencer = Some(original.verifying_key());
    holder.accept(payload, facts).await.unwrap();
    let query = async |holder: &Custodian| {
        let GateAnswer::Feed(query) = answer_gate(
            holder,
            GateCall::Feed {
                handle: policy.handle,
            },
        )
        .await
        else {
            panic!("expected a fresh feed request");
        };
        query
    };
    let before = query(&holder).await;
    drop(holder);
    let change = |keys: &BrokerKeys| {
        let cut = rtk_broker::cut::Cut::new(keys.verifying_key(), Vec::new());
        keys.rotate(dir.path(), None, None, &cut, env.now())
            .unwrap()
    };
    let first = change(&original);
    let second = change(&load());
    let live = load().verifying_key();
    let holder = env.open().await;
    assert!(
        holder
            .pin_feed_history(live, std::slice::from_ref(&first))
            .await
            .is_err()
    );
    assert!(
        holder
            .pin_feed_history(live, &[second.clone(), first.clone()])
            .await
            .is_err()
    );
    let path = [first, second];
    holder.pin_feed_history(live, &path).await.unwrap();
    let after = query(&holder).await;
    assert_ne!(before.nonce, after.nonce);
    assert_eq!(before.spaces, after.spaces);
    assert_eq!(before.cursors, after.cursors);
    drop(holder);
    let holder = env.open().await;
    holder.pin_feed_history(live, &path).await.unwrap();
    assert_eq!(query(&holder).await, after);
}

/// A signed snapshot from a listed server is insufficient without the two brokers'
/// completed admission for the device and space inside this delivery.
#[tokio::test]
async fn only_the_admitted_sequencer_can_refresh_a_partner_gift() {
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };
    use rtk_proto::admission::{AdmissionReceipt, JournalPermission, ValidatedAdmission};
    let env = Env::new();
    let c = env.open().await;
    let creator = Creator::new(1);
    // The receipt counts between two servers only for a person whose ID names the home (§18.1).
    let org = OrgId::from_bytes([2; 16]);
    let nonce = [7; 16];
    let recipient = rtk_proto::PrincipalCredential::id_for_home(org, nonce);
    let mut policy = own_policy(&creator, c.identity().custodian_key, env.now());
    policy.recipients[0].principal = recipient;
    let handle = policy.handle;
    let payload = import_payload(&c, &creator, &policy, &token(), env.now()).await;
    let home = key(KeyClass::Broker);
    let peer = key(KeyClass::Broker);
    c.pin_feed(home.verifying_key()).unwrap();
    c.pin_partners(org, vec![(peer.verifying_key(), Org::new().pins())])
        .unwrap();
    let mut facts = creator.facts(IngestOrigin::Import);
    facts.sequencer = Some(peer.verifying_key());
    c.accept(payload, facts).await.unwrap();
    let GateAnswer::Feed(q) = answer_gate(&c, GateCall::Feed { handle }).await else {
        panic!("missing query")
    };
    let proof = |space, device, validator: &SigningKey, sequencer: &SigningKey| {
        let signer = device_key();
        let principal = recipient;
        let certificate = Signed::sign(
            DeviceCertificate {
                device,
                principal,
                device_key: signer.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(device),
                issued_at: START,
            },
            &signer,
        )
        .unwrap();
        let permission = Signed::sign(
            JournalPermission {
                home: None,
                device,
                principal,
                org,
                space,
                sequencer: rtk_proto::BrokerId::from_key(&sequencer.verifying_key()),
                expires: START.saturating_add(DurationMs::from_hours(1)),
                consent: None,
            },
            &signer,
        )
        .unwrap();
        let validation = Signed::sign(
            ValidatedAdmission {
                home_nonce: Some(nonce),
                certificate,
                permission,
            },
            validator,
        )
        .unwrap();
        Box::new(
            Signed::sign(
                AdmissionReceipt {
                    validation,
                    generation: rtk_types::Generation(1),
                    joined_at: rtk_types::Seq(1),
                    accepted_at: START,
                },
                sequencer,
            )
            .unwrap(),
        )
    };
    let apply = |admission, signer: &SigningKey| GateCall::ApplyFeed {
        handle,
        snapshot: SignedSpace::default().snapshot(q.clone(), signer, env.now()),
        openings: Some(SignedSpace::default().openings()),
        admission,
    };
    for invalid in [
        apply(None, &peer),
        apply(None, &home),
        apply(Some(proof(space(), q.device, &peer, &peer)), &peer),
        apply(Some(proof(space(), q.device, &home, &home)), &peer),
        apply(
            Some(proof(
                rtk_types::SpaceId::from_bytes([99; 16]),
                q.device,
                &home,
                &peer,
            )),
            &peer,
        ),
        apply(
            Some(proof(space(), DeviceId::from_bytes([99; 16]), &home, &peer)),
            &peer,
        ),
        apply(Some(proof(space(), q.device, &home, &peer)), &home),
    ] {
        assert!(matches!(
            answer_gate(&c, invalid).await,
            GateAnswer::Refused(_)
        ));
    }
    assert_eq!(
        answer_gate(
            &c,
            apply(Some(proof(space(), q.device, &home, &peer)), &peer)
        )
        .await,
        GateAnswer::Done
    );
    drop(c);
    let reopened = env.open().await;
    reopened.pin_feed(home.verifying_key()).unwrap();
    assert_eq!(
        answer_gate(&reopened, GateCall::Feed { handle }).await,
        GateAnswer::Refused(Outcome::NotAdmitted)
    );
}

#[cfg(feature = "remote-custodian")]
#[tokio::test]
async fn remote_entry_requires_the_creators_deciding_device() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let env = Env::new();
    let mut config = env.config();
    config.conformance.constructions = vec![rtk_custodian::REMOTE.into()];
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let own = custodian.identity().custodian_key;
    let laptop = Device::new(20, Some(own));
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let mut org = Org::new();
    let now = env.now();
    org.publish(creator.principal, &[&laptop, &phone], &controller, now);
    custodian.pin_keys(org.pins());
    let evidence = org.names(creator.principal, &phone, &[&controller], now);
    let (client, stop, task) = remote_pair(&env, &custodian).await;
    let published = Some(custodian.statement().unwrap().statement.digest().unwrap());
    let policy = own_policy(&creator, own, now);
    let value = token();
    let mut request = creator.request(&policy, IngestOrigin::Import, own, value.len(), now);
    request.recipients[0].principal = creator.principal;
    request.recipients[0].device = laptop.id;
    let pending = custodian
        .put(&creator.context(), request, Zeroizing::new(value))
        .await;
    assert!(
        matches!(pending, IngestAnswer::PendingActivation { .. }),
        "{pending:?}"
    );

    let activate = async |key: &SigningKey, grants: Vec<rtk_secrets::policy::SignedGrant>| {
        let mut statement = creator
            .confirm_with_grants(key, &policy, &grants, now)
            .statement;
        statement.class = CeremonyClass::SecretActivation;
        statement.proposal = rtk_custodian::ingest::proposal_id(&policy).unwrap();
        let call = GateCall::ActivateEntry {
            creator: creator.context(),
            handle: policy.handle,
            confirmation: Signed::sign(statement, key).unwrap(),
            device_key: key.verifying_key(),
            grants,
            evidence: rtk_custodian::ingest::Delivery {
                named: vec![evidence.clone()],
                local: vec![],
            },
        };
        let (GateAnswer::Activated(answer), _) = client.call(call, published).await.unwrap() else {
            panic!("expected activation response")
        };
        *answer
    };
    assert_eq!(
        activate(&device_key(), vec![]).await,
        IngestAnswer::Refused(Outcome::PolicyDenied)
    );
    let unrelated = rtk_secrets::policy::SignedGrant::sign(
        ControllerGrant {
            kind: ControllerGrantKind::PassThrough,
            creator: creator.principal,
            handle: policy.handle,
            generation: policy.generation,
            recipient: creator.principal,
            destination: policy.uses[0].destination.clone(),
            use_name: policy.uses[0].name.clone(),
            expires: policy.expires,
            acknowledgment: "pass-through".into(),
        },
        &key(KeyClass::Controller),
    )
    .unwrap();
    assert_eq!(
        activate(&phone.key, vec![unrelated]).await,
        IngestAnswer::Refused(Outcome::PolicyDenied)
    );
    // Only the first accepted confirmation can seal this pending import.
    sealed(activate(&phone.key, vec![]).await);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// PRD §17.5, §17.6: at a custodian on another machine a bridge's credential is typed for the bridge
/// and the destinations its operator named there, whatever the bridge's machine proposes.
#[cfg(feature = "remote-custodian")]
#[tokio::test]
async fn a_remote_custodian_takes_one_bridges_credential_for_its_named_destinations() {
    use rtk_custodian::protocol::{EntryPreview, GateAnswer, GateCall, ValueSource};
    use rtk_secrets::policy::ParameterRule;
    const SLACK: &str = "https://slack.example";
    const FILES: &str = "https://files.example";
    let env = Env::new();
    let mut config = env.config();
    config.conformance.constructions = vec![rtk_custodian::REMOTE.into()];
    let custodian = Custodian::open(config).await.unwrap();
    let (bridge, other) = (Creator::new(1), Creator::new(2));
    let own = custodian.identity().custodian_key;
    let now = env.now();
    custodian.pin_keys(Org::new().pins());
    custodian.serve_only(
        rtk_custodian::ServedBridge::new(
            bridge.principal,
            "slack",
            ["TEAM".to_owned()],
            [format!("{SLACK}/"), FILES.to_owned()],
        )
        .unwrap(),
    );
    let (client, stop, task) = remote_pair(&env, &custodian).await;
    let published = Some(custodian.statement().unwrap().statement.digest().unwrap());
    let tokens = rtk_ipc::TokenRegistry::new();
    let credential = tokens.mint(&mut OsRng).unwrap();
    let path = env.dir.path().join("entry.sock");
    let listener =
        rtk_ipc::IpcListener::bind(&path, rtk_ipc::PeerAuthorization::for_current_user(tokens))
            .await
            .unwrap();
    let entries = tokio::spawn(rtk_custodian::remote::serve_entries(
        custodian.clone(),
        listener,
    ));
    let value = Zeroizing::new(token());
    let credential_for = |creator: &Creator, platform: &str, account: &str, to: [&str; 2]| {
        let mut clause = bound(
            "bridge-platform",
            "send",
            "bridge-platform",
            Destination::Origin {
                origin: to[0].to_owned(),
                identity_pin: [0; 32],
            },
            MraClass::Mra3,
            EffectClass::E3,
        );
        let gateway_pin = "0".repeat(64);
        for (name, value) in [
            ("platform", platform),
            ("account", account),
            ("gateway", to[1]),
            ("gateway_pin", &gateway_pin),
        ] {
            clause.parameters.insert(
                name.to_owned(),
                ParameterRule::Enumeration([value.to_owned()].into()),
            );
        }
        let mut policy = own_policy(creator, own, now);
        policy.uses = vec![clause];
        policy
    };
    let plan = async |creator: &Creator, policy: &UsePolicy| {
        let mut request = creator.request(policy, IngestOrigin::Import, own, value.len(), now);
        request.recipients[0].principal = creator.principal;
        let (answer, seen) = client
            .call(
                GateCall::PlanEntry {
                    creator: creator.context(),
                    request,
                    expires: now.saturating_add(DurationMs::from_mins(10)),
                },
                published,
            )
            .await
            .unwrap();
        assert_eq!(seen.bridge, Some(bridge.principal));
        answer
    };
    let elsewhere = "https://elsewhere.example";
    for (whose, creator, policy) in [
        (
            "another bridge",
            &other,
            credential_for(&other, "slack", "TEAM", [SLACK, FILES]),
        ),
        (
            "another platform",
            &bridge,
            credential_for(&bridge, "teams", "TEAM", [SLACK, FILES]),
        ),
        (
            "another account",
            &bridge,
            credential_for(&bridge, "slack", "OTHER", [SLACK, FILES]),
        ),
        (
            "another origin",
            &bridge,
            credential_for(&bridge, "slack", "TEAM", [elsewhere, FILES]),
        ),
        (
            "another gateway",
            &bridge,
            credential_for(&bridge, "slack", "TEAM", [SLACK, elsewhere]),
        ),
        ("another adapter", &bridge, own_policy(&bridge, own, now)),
    ] {
        assert_eq!(
            plan(creator, &policy).await,
            GateAnswer::Refused(Outcome::PolicyDenied),
            "{whose}"
        );
    }

    let policy = credential_for(&bridge, "slack", "TEAM", [SLACK, FILES]);
    let GateAnswer::Entry(id) = plan(&bridge, &policy).await else {
        panic!("missing entry")
    };
    let mut stream = rtk_ipc::connect_local(&path, &credential).await.unwrap();
    stream
        .send(&rtk_codec::to_vec(&(id, ValueSource::Stdin)).unwrap())
        .await
        .unwrap();
    let preview: EntryPreview = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap();
    let notice = preview.bridge_notice().unwrap();
    for told in [
        "slack bridge",
        &bridge.principal.to_string(),
        &preview.space.to_string(),
        &format!("To send: {SLACK}, account \"TEAM\", gateway \"{FILES}\""),
    ] {
        assert!(notice.contains(told), "{told}: {notice}");
    }
    stream.send(&value).await.unwrap();
    let answer: IngestAnswer = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap();
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{answer:?}"
    );
    entries.abort();
    assert!(entries.await.unwrap_err().is_cancelled());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[cfg(feature = "remote-custodian")]
#[tokio::test]
async fn ending_an_entry_invalidates_even_an_open_preview() {
    use rtk_custodian::protocol::{EntryPreview, GateAnswer, GateCall, ValueSource};
    let env = Env::new();
    let mut config = env.config();
    config.conformance.constructions = vec![rtk_custodian::REMOTE.into()];
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let own = custodian.identity().custodian_key;
    let now = env.now();
    let (client, stop, task) = remote_pair(&env, &custodian).await;
    let published = Some(custodian.statement().unwrap().statement.digest().unwrap());
    let tokens = rtk_ipc::TokenRegistry::new();
    let credential = tokens.mint(&mut OsRng).unwrap();
    let path = env.dir.path().join("entry.sock");
    let listener =
        rtk_ipc::IpcListener::bind(&path, rtk_ipc::PeerAuthorization::for_current_user(tokens))
            .await
            .unwrap();
    let entries = tokio::spawn(rtk_custodian::remote::serve_entries(
        custodian.clone(),
        listener,
    ));
    let value = Zeroizing::new(token());
    let plan = async |policy: &UsePolicy| {
        let mut request = creator.request(policy, IngestOrigin::Import, own, value.len(), now);
        request.recipients[0].principal = creator.principal;
        client
            .call(
                GateCall::PlanEntry {
                    creator: creator.context(),
                    request,
                    expires: now.saturating_add(DurationMs::from_mins(10)),
                },
                published,
            )
            .await
            .unwrap()
            .0
    };
    assert_eq!(
        plan(&own_policy(&creator, own, now)).await,
        GateAnswer::Refused(Outcome::CapabilityAbsent)
    );
    custodian.pin_keys(Org::new().pins());
    for end in 0..4 {
        let policy = own_policy(&creator, own, now);
        let GateAnswer::Entry(id) = plan(&policy).await else {
            panic!("missing entry")
        };
        let mut stream = rtk_ipc::connect_local(&path, &credential).await.unwrap();
        stream
            .send(&rtk_codec::to_vec(&(id, ValueSource::Stdin)).unwrap())
            .await
            .unwrap();
        let preview: EntryPreview = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap();
        assert_eq!(preview.policy, policy);
        let handle = policy.handle;
        let generation = policy.generation;
        let close = match end {
            0 => GateCall::Revoke { handle },
            1 => GateCall::Burn { handle },
            2 => GateCall::Retire { handle, generation },
            _ => GateCall::FinishImport { handle, generation },
        };
        assert_eq!(
            client.call(close, published).await.unwrap().0,
            GateAnswer::Done
        );
        stream.send(&value).await.unwrap();
        let answer: IngestAnswer = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap();
        assert_eq!(answer, IngestAnswer::Refused(Outcome::NotFound));
    }
    entries.abort();
    assert!(entries.await.unwrap_err().is_cancelled());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn installed_import_requires_the_creators_deciding_device() {
    let env = Env::new();
    let custodian = env.open().await;
    custodian.stand_apart();
    let creator = Creator::new(1);
    let own = custodian.identity().custodian_key;
    let laptop = Device::new(20, Some(own));
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let mut org = Org::new();
    let now = env.now();
    org.publish(creator.principal, &[&laptop, &phone], &controller, now);
    let evidence = org.names(creator.principal, &phone, &[&controller], now);
    let policy = own_policy(&creator, own, now);
    let value = token();
    let mut request = creator.request(&policy, IngestOrigin::Import, own, value.len(), now);
    request.recipients[0].principal = creator.principal;
    request.recipients[0].device = laptop.id;
    let pending = custodian
        .put(&creator.context(), request, Zeroizing::new(value))
        .await;
    assert!(
        matches!(pending, IngestAnswer::PendingActivation { .. }),
        "{pending:?}"
    );

    let activate = async |key: &SigningKey, proofs: &[KeyEvidence]| {
        let mut statement = creator
            .confirm_with_grants(key, &policy, &[], now)
            .statement;
        statement.class = CeremonyClass::SecretActivation;
        statement.proposal = rtk_custodian::ingest::proposal_id(&policy).unwrap();
        custodian
            .activate_named(
                &creator.context(),
                policy.handle,
                &Signed::sign(statement, key).unwrap(),
                &key.verifying_key(),
                &[],
                proofs,
            )
            .await
    };
    let proofs = &[evidence];
    assert_eq!(
        activate(&device_key(), proofs).await,
        IngestAnswer::Refused(Outcome::CapabilityAbsent)
    );
    custodian.pin_keys(org.pins());
    assert_eq!(
        activate(&device_key(), proofs).await,
        IngestAnswer::Refused(Outcome::PolicyDenied)
    );
    assert_eq!(
        activate(&phone.key, &[]).await,
        IngestAnswer::Refused(Outcome::PolicyInputStale)
    );
    sealed(activate(&phone.key, proofs).await);
}

/// A counter as a vendor would sell it, in software: it signs its identity and count over the
/// challenge, and its vendor signed its key and identity.
struct Chip {
    vendor: ed25519_dalek::SigningKey,
    key: ed25519_dalek::SigningKey,
    identity: [u8; 32],
    count: std::sync::atomic::AtomicU64,
}
impl Chip {
    fn new(vendor: &ed25519_dalek::SigningKey, count: u64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            vendor: vendor.clone(),
            key: ed25519_dalek::SigningKey::from_bytes(&random32()),
            identity: random32(),
            count: count.into(),
        })
    }
    fn pin(&self) -> VendorPin {
        VendorPin {
            vendor: "counters.test".into(),
            root: self.vendor.verifying_key().to_bytes().to_vec(),
            irreversible: true,
        }
    }
}
impl CounterDriver for Chip {
    fn vendor(&self) -> &str {
        "counters.test"
    }
    fn attest(&self, challenge: &[u8; 32]) -> rtk_custodian::Result<Vec<u8>> {
        use ed25519_dalek::Signer;
        let key = self.key.verifying_key().to_bytes();
        let count = self
            .count
            .load(std::sync::atomic::Ordering::SeqCst)
            .to_be_bytes();
        let issued = self.vendor.sign(&[key, self.identity].concat()).to_bytes();
        let said = [challenge.as_slice(), &self.identity, &count].concat();
        Ok([
            key.as_slice(),
            &self.identity,
            &issued,
            &count,
            &self.key.sign(&said).to_bytes(),
        ]
        .concat())
    }
    fn verify(
        &self,
        root: &[u8],
        challenge: &[u8; 32],
        attestation: &[u8],
    ) -> rtk_custodian::Result<Reading> {
        let refused = || rtk_custodian::Error::new(Outcome::SignatureInvalid, "attestation");
        let check = |key: &[u8], message: &[u8], signature: &[u8]| {
            ed25519_dalek::VerifyingKey::from_bytes(key.try_into().map_err(|_| refused())?)
                .and_then(|key| {
                    key.verify_strict(message, &ed25519_dalek::Signature::from_slice(signature)?)
                })
                .map_err(|_| refused())
        };
        check(root, &attestation[..64], &attestation[64..128])?;
        check(
            &attestation[..32],
            &[
                challenge.as_slice(),
                &attestation[32..64],
                &attestation[128..136],
            ]
            .concat(),
            &attestation[136..],
        )?;
        Ok(Reading {
            identity: rtk_secrets::CounterId(attestation[32..64].try_into().unwrap()),
            value: u64::from_be_bytes(attestation[128..136].try_into().unwrap()),
        })
    }
    fn advance(&self) -> rtk_custodian::Result<()> {
        self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// Everything a snapshot of the custodian's disk has: its store, its key file and the binding.
fn copy_disk(from: &std::path::Path, to: &std::path::Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

/// §25 A3, §7.11 "Restoration cannot re-spend": a snapshot of the whole disk brings the store and
/// the key file back together, so only a counter outside of it shows the restore. It proves
/// something to others once the log has its identity, and a replaced one leaves what was before
/// unverified unless it still attests its last count.
#[tokio::test]
async fn a_counter_in_hardware_shows_that_the_whole_disk_was_restored() {
    let vendor = ed25519_dalek::SigningKey::from_bytes(&random32());
    for hardware in [false, true] {
        let env = Env::new();
        let now = env.now();
        let creator = Creator::new(1);
        let chip = Chip::new(&vendor, 40);
        let open = |env: &Env| {
            let mut config = env.config();
            config.key_store = key_file(env.dir.path());
            let counter = hardware.then(|| {
                HardwareCounter::attach(
                    chip.clone(),
                    chip.pin(),
                    env.dir.path(),
                    config.key_store.as_ref(),
                )
                .unwrap()
            });
            async move {
                match counter {
                    Some(counter) => Custodian::open_counted(config, counter).await,
                    None => Custodian::open(config).await,
                }
                .unwrap()
            }
        };
        let custodian = open(&env).await;
        let put = async |custodian: &Custodian| {
            let policy = own_policy(&creator, custodian.identity().custodian_key, now);
            let value = token();
            let request = creator.request(
                &policy,
                IngestOrigin::Import,
                custodian.identity().custodian_key,
                value.len(),
                now,
            );
            custodian
                .put(&creator.context(), request, Zeroizing::new(value))
                .await
        };
        assert!(matches!(
            put(&custodian).await,
            IngestAnswer::PendingActivation { .. }
        ));
        drop(custodian);
        env.closed().await;
        let disk = tempfile::tempdir().unwrap();
        copy_disk(env.dir.path(), disk.path());

        // An ordinary restart is no restore.
        let custodian = open(&env).await;
        assert!(matches!(
            put(&custodian).await,
            IngestAnswer::PendingActivation { .. }
        ));
        drop(custodian);
        env.closed().await;
        copy_disk(disk.path(), env.dir.path());
        let custodian = open(&env).await;
        let answer = put(&custodian).await;
        if hardware {
            assert!(
                matches!(answer, IngestAnswer::Refused(Outcome::PolicyDenied)),
                "{answer:?}"
            );
        } else {
            assert!(
                matches!(answer, IngestAnswer::PendingActivation { .. }),
                "{answer:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_hardware_counter_counts_for_others_once_the_log_has_its_identity() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    use rtk_custodian::serve::answer_gate;
    let vendor = ed25519_dalek::SigningKey::from_bytes(&random32());
    let env = Env::new();
    let now = env.now();
    let mut org = Org::new();
    let (me, controller) = (principal(1), key(KeyClass::Controller));
    let chip = Chip::new(&vendor, 40);
    let attach = |chip: &std::sync::Arc<Chip>, pin| {
        HardwareCounter::attach(chip.clone(), pin, env.dir.path(), env.key_store.as_ref())
    };
    // A vendor nobody pinned, one whose devices can be reset, and another one's root.
    for pin in [
        VendorPin {
            vendor: "others.test".into(),
            ..chip.pin()
        },
        VendorPin {
            irreversible: false,
            ..chip.pin()
        },
        VendorPin {
            root: ed25519_dalek::SigningKey::from_bytes(&random32())
                .verifying_key()
                .to_bytes()
                .to_vec(),
            ..chip.pin()
        },
    ] {
        assert!(attach(&chip, pin).is_err());
    }
    let counter = attach(&chip, chip.pin()).unwrap();
    assert!(counter.record().whole_history);
    let custodian = Custodian::open_counted(env.config(), counter)
        .await
        .unwrap();
    custodian.pin_keys(org.pins());
    let mut laptop = Device::new(20, Some(custodian.identity().custodian_key));
    let provision = async |custodian: &Custodian, org: &Org, laptop: &Device| {
        custodian
            .provision_named_device(&org.names(me, laptop, &[], now), &[])
            .await
            .unwrap();
        matches!(
            answer_gate(custodian, GateCall::VQuorum).await,
            GateAnswer::VQuorum(true)
        )
    };
    let entry = |custodian: &Custodian| rtk_kt::KtAttribute::CustodianConformance {
        custodian_key: custodian.identity().custodian_key,
        statement_key: custodian.identity().statement_key,
        earlier: vec![],
        digest: custodian.statement().unwrap().statement.digest().unwrap(),
    };
    org.publish(me, &[&laptop], &controller, now);
    assert!(!provision(&custodian, &org, &laptop).await);
    laptop.conformance = Some(entry(&custodian));
    org.publish(me, &[&laptop], &controller, now);
    assert!(provision(&custodian, &org, &laptop).await);
    drop(custodian);
    env.closed().await;

    // Another device does not pass for this one. Bound as its replacement, while the first still
    // answers, it keeps the history. The log has to have it again.
    let next = Chip::new(&vendor, 7);
    assert!(attach(&next, next.pin()).is_err());
    let replace = |next: &std::sync::Arc<Chip>, retiring: Option<&HardwareCounter>| {
        HardwareCounter::replace(
            next.clone(),
            next.pin(),
            env.dir.path(),
            env.key_store.as_ref(),
            retiring,
        )
        .unwrap()
    };
    let first = attach(&chip, chip.pin()).unwrap();
    let second = replace(&next, Some(&first));
    assert!(second.record().whole_history);
    let custodian = Custodian::open_counted(env.config(), second).await.unwrap();
    custodian.pin_keys(org.pins());
    assert!(!provision(&custodian, &org, &laptop).await);
    laptop.conformance = Some(entry(&custodian));
    org.publish(me, &[&laptop], &controller, now);
    assert!(provision(&custodian, &org, &laptop).await);
    drop(custodian);
    env.closed().await;
    // The second one is lost without a last word.
    assert!(!replace(&Chip::new(&vendor, 0), None).record().whole_history);
}

/// §4.7 and §3.9: the administrator admitted the deciding device here, and it was revoked somewhere
/// else. The log says so within the hour that an admission alone lasts.
#[tokio::test]
async fn an_admitted_device_that_was_revoked_elsewhere_confirms_nothing() {
    let env = Env::new();
    let custodian = env.open().await;
    custodian.stand_apart();
    let creator = Creator::new(1);
    let own = custodian.identity().custodian_key;
    let laptop = Device::new(20, Some(own));
    let phone = Device::new(3, None);
    let controller = key(KeyClass::Controller);
    let mut org = Org::new();
    let signer = key(KeyClass::IdentityAuthority);
    let signers = rtk_identity::OrgSigners::new(vec![signer.verifying_key()], 1).unwrap();
    let mut pins = org.pins();
    pins.root = pins.root.pinned(0, Some(signers.clone())).unwrap();
    custodian.pin_keys(pins);
    let admission = rtk_custodian::ingest::ImportDevice {
        principal: creator.principal,
        device: phone.id,
        key: phone.key.verifying_key(),
        controllers: vec![KeyMaterial::Ed25519(controller.verifying_key())],
        admitted_at: Some(env.now()),
    };
    let import = async || {
        let now = env.now();
        let policy = own_policy(&creator, own, now);
        let value = token();
        let mut request = creator.request(&policy, IngestOrigin::Import, own, value.len(), now);
        request.recipients[0].principal = creator.principal;
        request.recipients[0].device = laptop.id;
        let pending = custodian
            .put(&creator.context(), request, Zeroizing::new(value))
            .await;
        assert!(
            matches!(pending, IngestAnswer::PendingActivation { .. }),
            "{pending:?}"
        );
        policy
    };
    let activate = async |policy: &UsePolicy, named: Vec<KeyEvidence>| {
        let mut statement = creator
            .confirm_with_grants(&phone.key, policy, &[], env.now())
            .statement;
        statement.class = CeremonyClass::SecretActivation;
        statement.proposal = rtk_custodian::ingest::proposal_id(policy).unwrap();
        custodian
            .activate_delivery(
                &creator.context(),
                policy.handle,
                &Signed::sign(statement, &phone.key).unwrap(),
                &phone.key.verifying_key(),
                &[],
                &rtk_custodian::ingest::Delivery {
                    named,
                    local: vec![],
                },
                Some(&admission),
            )
            .await
    };
    // The log may not list a device that was just let in.
    sealed(activate(&import().await, vec![]).await);
    env.clock.advance(DurationMs::from_mins(61));
    let policy = import().await;
    assert_eq!(
        activate(&policy, vec![]).await,
        IngestAnswer::Refused(Outcome::PolicyInputStale)
    );
    let now = env.now();
    org.publish(creator.principal, &[&laptop, &phone], &controller, now);
    let earlier = org.names(creator.principal, &phone, &[&controller], now);
    let old = std::mem::replace(&mut org.root, key(KeyClass::OrgRoot));
    org.authority = key(KeyClass::IdentityAuthority);
    let mut standing = org.names(creator.principal, &phone, &[&controller], now);
    let mut rotation = rtk_identity::SignedOrgRootRotation::sign(
        rtk_identity::OrgRootRotation {
            org: org.id,
            old_root: old.verifying_key(),
            new_root: org.root.verifying_key(),
            generation: 1,
            issued_at: START,
            agreed_by: signers.clone(),
            signers,
            authorities: vec![standing.authority.clone()],
        },
        &old,
        &org.root,
    )
    .unwrap();
    standing.rotations = vec![rtk_identity::OrgRootStatement::Rotation {
        rotation: rotation.clone(),
    }];
    assert!(matches!(
        activate(&policy, vec![standing.clone()]).await,
        IngestAnswer::Refused(_)
    ));
    rotation.add_signer(&signer).unwrap();
    standing.rotations = vec![rtk_identity::OrgRootStatement::Rotation { rotation }];
    sealed(activate(&policy, vec![standing.clone()]).await);

    let policy = import().await;
    assert!(matches!(
        activate(&policy, vec![earlier]).await,
        IngestAnswer::Refused(_)
    ));
    standing.rotations.clear();
    sealed(activate(&policy, vec![standing]).await);

    let policy = import().await;
    org.publish(creator.principal, &[&laptop], &controller, now);
    let revoked = org.names(creator.principal, &phone, &[&controller], now);
    assert_eq!(
        activate(&policy, vec![revoked]).await,
        IngestAnswer::Refused(Outcome::PolicyInputStale)
    );
}

/// §7.6. Even an installation with just the original feed pin follows only
/// authentic changes. A second, correctly signed branch cannot displace one it took.
#[tokio::test]
async fn follow_keys_rejects_a_forgery_and_remembers_which_change_it_took() {
    use rtk_broker::{BrokerKeys, KT_KEY_NAME, KeyLine, KeyNews};
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };

    let env = Env::new();
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let keys = BrokerKeys::load_or_create(dir.path(), KT_KEY_NAME).unwrap();
    let original = keys.verifying_key();
    let seed = Zeroizing::new(std::fs::read(dir.path().join("broker.seed")).unwrap());
    let mut copy = rtk_crypto::private_fs::create(other.path().join("broker.seed")).unwrap();
    std::io::Write::write_all(&mut copy, &seed).unwrap();
    drop(copy);
    let issue = |path: &std::path::Path| {
        let cut = rtk_broker::cut::Cut::new(original, Vec::new());
        keys.rotate(path, None, None, &cut, env.now()).unwrap()
    };
    let first = issue(dir.path());
    let other = issue(other.path());
    let target = first.verify().unwrap().broker;
    let rival = other.verify().unwrap().broker;
    let org = Org::new();
    let news = |change| {
        rtk_codec::to_vec(&KeyNews {
            line: KeyLine::new(vec![change]),
            head: CheckpointNote::sign(org.log.head(), &org.log_key).unwrap(),
            logged: Vec::new(),
        })
        .unwrap()
    };
    let genuine = news(first);
    // Substitute the rival's public key in a well-formed transition, retaining both signatures.
    let mut forged = genuine.clone();
    let start = forged
        .windows(32)
        .position(|bytes| bytes == target.to_bytes())
        .unwrap();
    forged[start..start + 32].copy_from_slice(&rival.to_bytes());
    KeyNews::decode(&forged).unwrap();
    let holder = env.open().await;
    holder.pin_feed(original).unwrap();
    assert!(matches!(
        answer_gate(&holder, GateCall::FollowKeys(forged)).await,
        GateAnswer::Refused(Outcome::SignatureInvalid)
    ));
    assert!(holder.pin_feed(rival).is_err());
    assert!(matches!(
        answer_gate(&holder, GateCall::FollowKeys(genuine)).await,
        GateAnswer::Done
    ));
    holder.pin_feed(target).unwrap();
    drop(holder);
    let reopened = env.open().await;
    reopened.pin_feed(original).unwrap();
    assert!(matches!(
        answer_gate(&reopened, GateCall::FollowKeys(news(other))).await,
        GateAnswer::Refused(Outcome::SignatureInvalid | Outcome::Fenced)
    ));
    reopened.pin_feed(target).unwrap();
    assert!(reopened.pin_feed(rival).is_err());
}

/// §7.6. What the witnesses of a partner's log signed counts for a custodian as it does for devices
/// and servers: a change has to stand in the log itself. That the own organization has no
/// independent witnesses changes nothing for the partner's server.
#[tokio::test]
async fn a_partner_server_is_followed_only_through_the_log_its_witnesses_saw() {
    use rtk_broker::{BrokerKeys, KT_KEY_NAME, KT_ORIGIN, KeyNews};
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };

    let env = Env::new();
    let keys = |dir: &std::path::Path| BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    // The log key in a private file, which the library hands to nobody.
    let log_key = |dir: &std::path::Path| {
        let file = std::fs::read(dir.join("broker.seed")).unwrap();
        let seed = file.strip_prefix(b"RTK-BROKER-2").unwrap_or(&file);
        let mut derived = [0; 32];
        rtk_crypto::hkdf_sha256(
            b"ratatoskr.broker.keys/1",
            &seed[..32],
            b"ratatoskr.broker.kt-log",
            &mut derived,
        )
        .unwrap();
        TransparencySigningKey::from_seed(KT_KEY_NAME, NoteRole::Log, &derived).unwrap()
    };
    let rotate = |dir: &std::path::Path| {
        let old = keys(dir);
        let cut = rtk_broker::cut::Cut::new(old.verifying_key(), Vec::new());
        old.rotate(dir, None, None, &cut, env.now()).unwrap()
    };
    let (own, thief) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let first = keys(own.path());
    let seed = "broker.seed";
    std::fs::copy(own.path().join(seed), thief.path().join(seed)).unwrap();

    let witnesses: Vec<_> = (1..=2)
        .map(|n| {
            let declares = key(KeyClass::Witness);
            let name = format!("w{n}.test");
            let signs =
                TransparencySigningKey::generate(&name, NoteRole::Witness, &mut OsRng).unwrap();
            let record = rtk_kt::WitnessRecord {
                public_key: signs.public_key(),
                declared_operator: format!("operator{n}"),
                declared_infrastructure: format!("rack{n}"),
                cosigning_endpoint: format!("https://{name}"),
                independence: independence(&n.to_string()),
                declaration_key: declares.verifying_key(),
                declaration_signature: None,
                name,
            };
            (signs, record.sign_declaration(&declares).unwrap())
        })
        .collect();
    let records = witnesses.iter().map(|(_, record)| record.clone()).collect();
    let mut log = TransparencyLog::open(
        KT_ORIGIN,
        VrfKey::from_secret(&[0x33; 32]),
        MemoryStore::new(),
    )
    .unwrap();
    let cosigned = |head: rtk_kt::LogHead, key: &TransparencySigningKey| {
        let mut note = CheckpointNote::sign(head, key).unwrap();
        for (signs, _) in &witnesses {
            let signature = rtk_kt::Cosignature::sign(signs, &note, env.now()).unwrap();
            let signature = signature.to_note_signature(&signs.public_key());
            note = note.with_signature(signature).unwrap();
        }
        note
    };
    let pins = KeyPins {
        origin: KT_ORIGIN.into(),
        log_key: first.transparency_key(),
        vrf: VrfKey::from_secret(&[0x33; 32]).public_key(),
        witnesses: WitnessPolicy::new(2, records, independence("host")).unwrap(),
        ..Org::new().pins()
    };

    let holder = env.open().await;
    let org = Org::new();
    holder.pin_keys(org.pins());
    holder
        .pin_feed(key(KeyClass::Broker).verifying_key())
        .unwrap();
    holder
        .pin_partners(org.id, vec![(first.verifying_key(), pins)])
        .unwrap();

    // The copied key signs another change, beside a head that the witnesses did sign.
    let before = cosigned(log.head(), &log_key(own.path()));
    rotate(thief.path());
    let added = CheckpointNote::sign(log.head(), &log_key(thief.path())).unwrap();
    let forged = KeyNews {
        line: keys(thief.path()).line(),
        head: before
            .with_signature(added.signatures()[0].clone())
            .unwrap(),
        logged: Vec::new(),
    };
    let change = rotate(own.path());
    let change = change.verify().unwrap().digest().unwrap();
    log.append_key_change(change, env.now()).unwrap();
    let genuine = KeyNews {
        line: keys(own.path()).line(),
        head: cosigned(log.head(), &log_key(own.path())),
        logged: vec![log.logged_key_change(&change).unwrap().unwrap()],
    };
    let unlogged = KeyNews {
        logged: Vec::new(),
        ..genuine.clone()
    };
    for news in [forged, unlogged] {
        let news = rtk_codec::to_vec(&news).unwrap();
        assert!(matches!(
            answer_gate(&holder, GateCall::FollowKeys(news)).await,
            GateAnswer::Refused(Outcome::SignatureInvalid)
        ));
    }
    let news = rtk_codec::to_vec(&genuine).unwrap();
    assert!(matches!(
        answer_gate(&holder, GateCall::FollowKeys(news)).await,
        GateAnswer::Done
    ));
}

fn independence(of: &str) -> rtk_kt::IndependenceStatement {
    rtk_kt::IndependenceStatement {
        controlling_entity: format!("entity{of}"),
        administrators: vec![format!("admin{of}")],
        hosting_account: format!("account{of}"),
        state_backend: format!("disk{of}"),
        infrastructure: vec![format!("rack{of}")],
    }
}

/// With one computer and a security key, the person activates an import by touching the key on the
/// device of the custodian itself (§20.1, §25 B3): where the log says that no agent reaches them
/// there, that the key is their controller now, and the key signed exactly this activation.
#[tokio::test]
async fn an_import_is_activated_by_a_security_key_where_no_agent_reaches_its_person() {
    let env = Env::new();
    let custodian = env.open().await;
    custodian.stand_apart();
    let creator = Creator::new(1);
    let own = custodian.identity().custodian_key;
    let laptop = Device::new(20, Some(own));
    let passkey = passkey::Passkey::new();
    let id = passkey.material().id().unwrap();
    let mut org = Org::new();
    let now = env.now();
    let mut policy = own_policy(&creator, own, now);
    policy.uses[0].class = rtk_types::UseClass::Mediated(MraClass::Mra4);
    policy.acknowledgments.reveal_equivalent = true;
    let mut statement = grant(&creator, &policy, &policy.uses[0], now)
        .grant
        .statement;
    statement.recipient = creator.principal;
    let digest = policy.digest().unwrap();
    use rtk_secrets::policy::SignedGrant;
    let bytes = SignedGrant::for_touch(&statement, digest, id).unwrap();
    let grants = [SignedGrant::touched(
        statement,
        digest,
        passkey.touched(&bytes),
    )];
    let value = token();
    let mut request = creator.request(&policy, IngestOrigin::Import, own, value.len(), now);
    request.recipients[0].principal = creator.principal;
    request.recipients[0].device = laptop.id;
    let pending = custodian
        .put(&creator.context(), request, Zeroizing::new(value))
        .await;
    assert!(
        matches!(pending, IngestAnswer::PendingActivation { .. }),
        "{pending:?}"
    );
    custodian.pin_keys(org.pins());

    let role = rtk_kt::ExternalKeyRoleBinding {
        key_fingerprint: id.0.to_vec(),
        role: rtk_proto::BindingRole::Controller.kt_name().into(),
        kt_position: 1,
        valid_from: START,
        expires_at: START.checked_add(DurationMs::from_days(90)),
        revoked_at: None,
        compromised_since: None,
    };
    let confirmed = creator
        .confirm_with_grants(&laptop.key, &policy, &grants, now)
        .statement;
    let mut confirmed = rtk_proto::CeremonyConfirmation {
        class: CeremonyClass::SecretActivation,
        proposal: rtk_custodian::ingest::proposal_id(&policy).unwrap(),
        device: laptop.id,
        ..confirmed
    };
    let touch = |confirmed: &rtk_proto::CeremonyConfirmation| {
        let bytes = rtk_crypto::signed_bytes(
            rtk_proto::sign::classes::CEREMONY_PRESENCE,
            &confirmed.presence_statement(),
        )
        .unwrap();
        confirmed
            .presence_statement()
            .confirmed_with(rtk_proto::Presence {
                key: id,
                signature: passkey.assert_for(
                    rtk_identity::SECURITY_KEY_PARTY,
                    rtk_identity::SECURITY_KEY_ORIGIN,
                    &rtk_crypto::sha256(&bytes),
                    passkey::PRESENT | passkey::VERIFIED,
                ),
            })
    };
    let good = touch(&confirmed);
    confirmed.proposal = rtk_types::ProposalId::from_bytes([9; 16]);
    let mut other = touch(&confirmed);
    other.proposal = good.proposal;

    // The same key also confirms a new secret for a different device. That creation
    // must verify the key independently of the import path.
    let target = X25519Secret::generate(&mut OsRng).public_key();
    let desk = Device::new(21, Some(target));
    let mut created = own_policy(&creator, target, now);
    created.recipients[0].device = Some(desk.id);
    let mut request = creator.request(&created, IngestOrigin::Generate, target, 0, now);
    request.recipients[0].principal = creator.principal;
    request.recipients[0].device = desk.id;
    let mut decision = creator
        .confirm_with_grants(&laptop.key, &created, &[], now)
        .statement;
    decision.class = CeremonyClass::SecretActivation;
    decision.device = laptop.id;
    decision.proposal = rtk_custodian::ingest::proposal_id(&created).unwrap();
    let generation = touch(&decision);

    let touchable = rtk_kt::KtAttribute::TouchDevice(laptop.id);
    let holds = |role| rtk_kt::KtAttribute::ExternalKeyRole(role);
    let revoked = rtk_kt::ExternalKeyRoleBinding {
        revoked_at: Some(2),
        ..role.clone()
    };
    let ended = rtk_kt::ExternalKeyRoleBinding {
        expires_at: Some(now),
        ..role.clone()
    };
    let separate = Outcome::SeparationRequired;
    for (case, attributes, confirmed, expected) in [
        (
            "an agent reaches the person",
            vec![holds(role.clone())],
            &good,
            Some(separate.clone()),
        ),
        (
            "the key was revoked",
            vec![touchable.clone(), holds(revoked)],
            &good,
            Some(separate.clone()),
        ),
        (
            "the role ended",
            vec![touchable.clone(), holds(ended)],
            &good,
            Some(separate.clone()),
        ),
        (
            "no role was ever recorded",
            vec![touchable.clone()],
            &good,
            Some(separate),
        ),
        (
            "the key signed another decision",
            vec![touchable.clone(), holds(role.clone())],
            &other,
            Some(Outcome::SignatureInvalid),
        ),
        (
            "the person's own decision",
            vec![touchable, holds(role)],
            &good,
            None,
        ),
    ] {
        org.publish_as(
            creator.principal,
            &[&laptop, &desk],
            vec![
                passkey.material(),
                KeyMaterial::Ed25519(org.second.verifying_key()),
            ],
            attributes,
            now,
        );
        let approval = rtk_custodian::ingest::CreationApproval {
            confirmation: Signed::sign(
                if confirmed == &other {
                    let mut wrong = generation.clone();
                    wrong.channel = other.channel.clone();
                    wrong
                } else {
                    generation.clone()
                },
                &laptop.key,
            )
            .unwrap(),
            device_key: laptop.key.verifying_key(),
            grants: vec![],
            delivery: rtk_custodian::ingest::Delivery {
                named: vec![
                    org.names(creator.principal, &laptop, &[], now),
                    org.names(creator.principal, &desk, &[], now),
                ],
                local: vec![],
            },
        };
        let generated = custodian
            .generate_confirmed(
                &creator.context(),
                request.clone(),
                GenerateSpec::Token { bytes: 32 },
                Some(&approval),
            )
            .await;
        match &expected {
            Some(outcome) => {
                assert_eq!(generated, IngestAnswer::Refused(outcome.clone()), "{case}")
            }
            None => assert_eq!(sealed(generated).envelopes[0].custodian_key, target),
        }
        let answer = custodian
            .activate_named(
                &creator.context(),
                policy.handle,
                &Signed::sign(confirmed.clone(), &laptop.key).unwrap(),
                &laptop.key.verifying_key(),
                &grants,
                &[org.names(creator.principal, &laptop, &[], now)],
            )
            .await;
        match expected {
            Some(outcome) => assert_eq!(answer, IngestAnswer::Refused(outcome), "{case}"),
            None => {
                sealed(answer);
            }
        }
    }
}

/// Old grants still round-trip byte for byte. A stored passkey grant needs no authenticator
/// at use time and never verifies for another destination or a different set of limits.
#[test]
fn stored_grants_bind_the_signer_and_limits_across_versions() {
    use rtk_secrets::policy::SignedGrant;
    let creator = Creator::new(1);
    let policy = own_policy(
        &creator,
        X25519Secret::generate(&mut OsRng).public_key(),
        START,
    );
    let mut facts = grant(&creator, &policy, &policy.uses[0], START);
    let old = rtk_codec::to_vec(&facts.grant).unwrap();
    let signed: Signed<ControllerGrant> = rtk_codec::from_slice(&old).unwrap();
    signed.verify(&facts.key.unwrap()).unwrap();
    assert_eq!(old, rtk_codec::to_vec(&signed).unwrap());
    assert_eq!(
        rtk_codec::from_slice::<SignedGrant>(&old).unwrap(),
        facts.grant
    );

    let passkey = passkey::Passkey::new();
    let key = passkey.material();
    let digest = policy.digest().unwrap();
    let bytes = SignedGrant::for_touch(&signed.statement, digest, key.id().unwrap()).unwrap();
    facts.grant = SignedGrant::touched(signed.statement, digest, passkey.touched(&bytes));
    assert!(
        rtk_codec::from_slice::<Signed<ControllerGrant>>(&rtk_codec::to_vec(&facts.grant).unwrap())
            .is_err()
    );
    facts.key = None;
    facts.passkey = Some(Box::new(key));
    facts.separation = rtk_types::ControllerSeparation::Cc2;
    let saved = rtk_codec::to_vec(&facts).unwrap();
    let mut restored: GrantFacts = rtk_codec::from_slice(&saved).unwrap();
    restored.verify(&policy, START).unwrap();
    let mut changed = policy.clone();
    changed.budget.count = Some(42);
    assert!(restored.verify(&changed, START).is_err());
    restored.separation = rtk_types::ControllerSeparation::Cc3;
    assert!(restored.verify(&policy, START).is_err());
    restored.separation = rtk_types::ControllerSeparation::Cc2;
    restored.grant.statement.destination = Destination::Origin {
        origin: "https://other.example".into(),
        identity_pin: [4; 32],
    };
    assert!(restored.verify(&policy, START).is_err());
}
