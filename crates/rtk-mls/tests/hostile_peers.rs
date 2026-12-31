mod common;
use common::*;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{self as mls, OpenMlsProvider};
use rtk_mls::*;
use rtk_proto::{DeviceCertificate, SignedHeader};
use rtk_types::*;

// Deliberately bypass the wrapper to model a malicious, correctly signing MLS member.
fn raw_package(w: &World, device: &mut Device, cert: &DeviceCertificate) -> mls::KeyPackage {
    let p = Provider::new(&w.crypto, &mut device.rng, &device.store);
    let caps = mls::Capabilities::builder()
        .ciphersuites(vec![
            mls::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        ])
        .extensions(vec![mls::ExtensionType::Unknown(REQUIREMENTS_EXTENSION)])
        .build();
    let ext = mls::Extensions::from_vec(vec![mls::Extension::Unknown(
        REQUIREMENTS_EXTENSION,
        mls::UnknownExtension(rtk_codec::to_vec(&w.supported).unwrap()),
    )])
    .unwrap();
    mls::KeyPackage::builder()
        .key_package_lifetime(mls::Lifetime::init(
            w.now.as_millis() / 1000 - 60,
            w.now.as_millis() / 1000 + 3600,
        ))
        .leaf_node_capabilities(caps)
        .leaf_node_extensions(ext)
        .build(
            mls::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            &p,
            &device.signer,
            mls::CredentialWithKey {
                credential: mls::BasicCredential::new(rtk_codec::to_vec(cert).unwrap()).into(),
                signature_key: device
                    .signer
                    .verifying_key()
                    .unwrap()
                    .to_bytes()
                    .to_vec()
                    .into(),
            },
        )
        .unwrap()
        .key_package()
        .clone()
}
fn raw_add(
    w: &World,
    group: Group,
    device: &mut Device,
    kp: mls::KeyPackage,
) -> (Vec<u8>, SignedHeader) {
    let header = device.header(group.space());
    let tx = device.store.transaction();
    let p = Provider::new(&w.crypto, &mut device.rng, &tx);
    let mut raw = mls::MlsGroup::load(
        p.storage(),
        &mls::GroupId::from_slice(group.space().as_bytes()),
    )
    .unwrap()
    .unwrap();
    raw.set_aad(header.aad().unwrap());
    let (commit, _, _) = raw.add_members(&p, &device.signer, &[kp]).unwrap();
    raw.merge_pending_commit(&p).unwrap();
    tx.commit();
    (commit.to_bytes().unwrap(), header)
}

#[test]
fn staged_commit_rejects_a_forged_certificate_and_a_wrong_leaf_key() {
    for wrong_key in [false, true] {
        let w = World::new();
        let mut alice = w.device(1);
        let mut bob = w.device(2);
        let mut carol = w.device(3);
        let group = alice.create(&w, space(), GroupPolicy::default());
        invite(&w, group, &mut alice, &mut bob);
        let mut cert = carol.certificate.clone();
        if wrong_key {
            cert = alice.certificate.clone();
        } else {
            cert.admitted_by = rtk_proto::Admitter::Device(DeviceId::from_bytes([99; 16]));
        }
        let kp = raw_package(&w, &mut carol, &cert);
        let (wire, header) = raw_add(&w, group, &mut alice, kp);
        {
            let tx = bob.store.transaction();
            let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
            assert!(matches!(
                group.process(&p, &wire, &header, &w.validation()),
                Err(Error::Credential)
            ));
        }
        assert_eq!(bob.info(&w, group).epoch, 1);
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        group.mark_contradicted(&p).unwrap();
        tx.commit();
        let header = bob.header(space());
        let p = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
        assert!(matches!(
            group.encrypt(&p, &bob.signer, &header, b"must stop", &w.validation()),
            Err(Error::Inactive)
        ));
    }
}

#[test]
fn staged_commit_rejects_a_membership_lock_violation() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let policy = GroupPolicy {
        membership: MembershipLock::Pair(alice.certificate.principal, bob.certificate.principal),
        ..Default::default()
    };
    let group = alice.create(&w, space(), policy);
    invite(&w, group, &mut alice, &mut bob);
    let cert = carol.certificate.clone();
    let kp = raw_package(&w, &mut carol, &cert);
    let (wire, header) = raw_add(&w, group, &mut alice, kp);
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert!(matches!(
            group.process(
                &p,
                &wire,
                &header,
                &rtk_mls::Validation {
                    verify_certificate: &|candidate| {
                        if candidate.device == cert.device {
                            Err(Error::Refused(rtk_types::Outcome::PolicyInputStale))
                        } else {
                            (w.validation().verify_certificate)(candidate)
                        }
                    },
                    ..w.validation()
                }
            ),
            Err(Error::MembershipLock)
        ));
    }
    assert_eq!(bob.info(&w, group).epoch, 1);
}

#[test]
fn authenticated_aad_mismatch_and_corrupted_ciphertext_are_rejected() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (header, wire) = alice.encrypt(&w, group, b"plaintext");
    let mut changed = header.statement.clone();
    changed.policy_generation = Generation(90);
    let changed = alice.signer.sign_statement(changed).unwrap();
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert!(matches!(
            group.process(&p, &wire, &changed, &w.validation()),
            Err(Error::AadMismatch)
        ));
    }
    // Change the actual public AAD on the wire, preserving a parseable TLS envelope.
    let aad = header.aad().unwrap();
    let offset = wire
        .windows(aad.len())
        .position(|slice| slice == aad)
        .unwrap();
    let mut forged = wire.clone();
    forged[offset + aad.len() - 1] ^= 1;
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert!(matches!(
            group.process(&p, &forged, &header, &w.validation()),
            Err(Error::Authentication)
        ));
    }
    assert_eq!(
        bob.decrypt(&w, group, &header, &wire).plaintext.as_slice(),
        b"plaintext"
    );
}

#[test]
fn authenticated_requirement_stripping_and_profile_changes_are_refused() {
    // The last two turn a sealed space transparent and a transparent one sealed (§6.2).
    let transparent: rtk_types::CapabilityId = "space.transparent".parse().unwrap();
    for change in 0..5 {
        let w = World::new();
        let mut alice = w.device(1);
        let mut bob = w.device(2);
        let mut policy = GroupPolicy {
            required: ["register".parse().unwrap()].into(),
            ..Default::default()
        };
        if change == 4 {
            policy.required.insert(transparent.clone());
        }
        let group = alice.create(&w, space(), policy.clone());
        invite(&w, group, &mut alice, &mut bob);
        let header = alice.header(space());
        let tx = alice.store.transaction();
        let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
        let mut raw =
            mls::MlsGroup::load(p.storage(), &mls::GroupId::from_slice(space().as_bytes()))
                .unwrap()
                .unwrap();
        let mut changed = policy;
        if change == 0 {
            changed.required.clear();
        } else if change == 1 {
            changed.profile = Profile::LongTermConfidential;
        } else if change == 3 {
            changed.required.insert(transparent.clone());
        } else if change == 4 {
            changed.required.remove(&transparent);
        }
        let exts = if change == 2 {
            mls::Extensions::default()
        } else {
            mls::Extensions::from_vec(vec![
                mls::Extension::Unknown(
                    REQUIREMENTS_EXTENSION,
                    mls::UnknownExtension(changed.encode().unwrap()),
                ),
                mls::Extension::RequiredCapabilities(mls::RequiredCapabilitiesExtension::new(
                    &[mls::ExtensionType::Unknown(REQUIREMENTS_EXTENSION)],
                    &[],
                    &[mls::CredentialType::Basic],
                )),
            ])
            .unwrap()
        };
        raw.set_aad(header.aad().unwrap());
        let (commit, _, _) = raw
            .update_group_context_extensions(&p, exts, &alice.signer)
            .unwrap();
        raw.merge_pending_commit(&p).unwrap();
        tx.commit();
        {
            let tx = bob.store.transaction();
            let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
            assert!(matches!(
                group.process(&p, &commit.to_bytes().unwrap(), &header, &w.validation()),
                Err(Error::PolicyChanged)
            ));
        }
        assert_eq!(bob.info(&w, group).epoch, 1);
    }
}

#[test]
fn new_member_external_commit_is_refused() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut eve = w.device(9);
    let group = alice.create(&w, space(), GroupPolicy::default());
    let p = Provider::new(&w.crypto, &mut alice.rng, &alice.store);
    let raw = mls::MlsGroup::load(p.storage(), &mls::GroupId::from_slice(space().as_bytes()))
        .unwrap()
        .unwrap();
    // The default policy never exports this. An MLS member can still construct an external commit.
    let group_info = raw
        .export_group_info(p.crypto(), &alice.signer, true)
        .unwrap()
        .to_bytes()
        .unwrap();
    let mls::MlsMessageBodyIn::GroupInfo(group_info) =
        mls::MlsMessageIn::tls_deserialize_exact(group_info)
            .unwrap()
            .extract()
    else {
        panic!()
    };
    let header = eve.header(space());
    let p = Provider::new(&w.crypto, &mut eve.rng, &eve.store);
    let caps = mls::Capabilities::builder()
        .ciphersuites(vec![
            mls::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        ])
        .extensions(vec![mls::ExtensionType::Unknown(REQUIREMENTS_EXTENSION)])
        .build();
    let params = mls::LeafNodeParameters::builder()
        .with_capabilities(caps)
        .build();
    let (_, bundle) = mls::MlsGroup::external_commit_builder()
        .with_aad(header.aad().unwrap())
        .build_group(
            &p,
            group_info,
            mls::CredentialWithKey {
                credential: mls::BasicCredential::new(rtk_codec::to_vec(&eve.certificate).unwrap())
                    .into(),
                signature_key: eve.certificate.device_key.to_bytes().to_vec().into(),
            },
        )
        .unwrap()
        .leaf_node_parameters(params)
        .load_psks(p.storage())
        .unwrap()
        .build(p.rand(), p.crypto(), &eve.signer, |_| true)
        .unwrap()
        .finalize(&p)
        .unwrap();
    let (commit, _, _) = bundle.into_contents();
    let wire = commit.to_bytes().unwrap();
    assert!(Envelope::decode(&wire).unwrap().external);
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    assert!(matches!(
        group.process(&p, &wire, &header, &w.validation()),
        Err(Error::ExternalCommit)
    ));
}

#[test]
fn forged_update_path_credential_is_verified_before_merge() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let mut raw = mls::MlsGroup::load(p.storage(), &mls::GroupId::from_slice(space().as_bytes()))
        .unwrap()
        .unwrap();
    let mut cert = alice.certificate.clone();
    cert.admitted_by = rtk_proto::Admitter::Device(DeviceId::from_bytes([99; 16]));
    let params = mls::LeafNodeParameters::builder()
        .with_credential_with_key(mls::CredentialWithKey {
            credential: mls::BasicCredential::new(rtk_codec::to_vec(&cert).unwrap()).into(),
            signature_key: alice.certificate.device_key.to_bytes().to_vec().into(),
        })
        .build();
    raw.set_aad(header.aad().unwrap());
    let commit = raw
        .self_update(&p, &alice.signer, params)
        .unwrap()
        .into_commit();
    raw.merge_pending_commit(&p).unwrap();
    tx.commit();
    {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        assert!(matches!(
            group.process(&p, &commit.to_bytes().unwrap(), &header, &w.validation()),
            Err(Error::Credential)
        ));
    }
    assert_eq!(bob.info(&w, group).epoch, 1);
}

#[test]
fn external_return_requires_the_same_device_key_and_space_and_refreshes_the_leaf() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let policy = GroupPolicy {
        external_rejoin: true,
        ..Default::default()
    };
    let group = alice.create(&w, space(), policy.clone());
    invite(&w, group, &mut alice, &mut bob);
    let point = {
        let p = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
        group
            .rejoin_point(&p, &bob.signer, &w.validation())
            .unwrap()
    };
    // Only the other member sees this epoch. Nothing from the old MLS store
    // is available on return, including the pending handshake.
    let update = alice.header(space());
    let current = {
        let p = Provider::new(&w.crypto, &mut alice.rng, &alice.store);
        group
            .self_update(&p, &alice.signer, &update, &w.validation())
            .unwrap();
        group
            .merge_pending(&p, &alice.signer, &[], &w.validation(), |_| Ok(()))
            .unwrap();
        group
            .rejoin_point(&p, &alice.signer, &w.validation())
            .unwrap()
    };
    bob.store = MemoryKv::default();
    let header = bob.header(space());
    let p = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
    assert!(
        group
            .external_rejoin(&p, &alice.signer, &point, &header, &policy, &w.validation())
            .is_err()
    );
    assert!(
        Group::from_space(SpaceId::from_bytes([71; 16]))
            .external_rejoin(&p, &bob.signer, &point, &header, &policy, &w.validation())
            .is_err()
    );
    assert!(
        group
            .external_rejoin(
                &p,
                &bob.signer,
                &point,
                &header,
                &GroupPolicy::default(),
                &w.validation()
            )
            .is_err()
    );
    let mut forged = current.clone();
    forged.statement.epoch += 1;
    assert!(
        group
            .external_rejoin_from(
                &p,
                &bob.signer,
                &alice.certificate,
                &forged,
                &header,
                &policy,
                &w.validation()
            )
            .is_err()
    );
    let wire = group
        .external_rejoin_from(
            &p,
            &bob.signer,
            &alice.certificate,
            &current,
            &header,
            &policy,
            &w.validation(),
        )
        .unwrap();
    assert!(Envelope::decode(&wire).unwrap().external);
    let changed = alice.process_commit(&w, group, &wire, &header, &[]);
    assert_eq!(changed.updates, [bob.certificate.clone()]);
    assert!(changed.removes.is_empty() && changed.adds.is_empty());
    assert_eq!(alice.info(&w, group).members.len(), 2);
    let (header, bytes) = alice.encrypt(&w, group, b"after return");
    assert_eq!(
        bob.decrypt(&w, group, &header, &bytes).plaintext.as_slice(),
        b"after return"
    );
}
