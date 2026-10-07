mod common;
use common::*;
use openmls::prelude::{self as mls, OpenMlsProvider};
use proptest::prelude::*;
use rtk_mls::*;
use rtk_types::*;

fn mutate(mut bytes: Vec<u8>, index: usize, mode: u8, byte: u8) -> Vec<u8> {
    let index = index % bytes.len();
    match mode {
        0 => bytes[index] ^= byte,
        1 => bytes.truncate(index),
        _ => bytes.insert(index, byte),
    }
    bytes
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn mutations_of_valid_welcomes_remain_bound_to_the_join(index in any::<usize>(), mode in 0u8..3, byte in any::<u8>()) {
        let w = World::new(); let mut alice = w.device(1); let mut bob = w.device(2);
        let group = alice.create(&w, space(), GroupPolicy::default());
        let kp = bob.key_package(&w); let consent = bob.consent(&w, &kp, space(), alice.certificate.principal);
        let header = alice.header(space());
        let tx = alice.store.transaction(); let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
        let messages = group.add_member(&p, &alice.signer, &header, &consent, &w.validation(), |_| Ok(())).unwrap();
        group.merge_pending(&p, &alice.signer, std::slice::from_ref(&messages.consent), &w.validation(), |_| Ok(())).unwrap(); tx.commit();
        let bytes = mutate(messages.welcome, index, mode, byte);
        let tx = bob.store.transaction(); let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        if let Ok(joined) = Group::join(&p, &bytes, &consent, &GroupPolicy::default(), &w.validation(), |_| Ok(())) {
            prop_assert_eq!(joined.space(), space());
            prop_assert_eq!(joined.info(&p, &w.validation()).unwrap().members.len(), 2);
            let key = joined.export_secret(&p, ExporterPurpose::SFrame, b"call or key id", &w.validation()).unwrap();
            let expected = alice.export(&w, group, ExporterPurpose::SFrame);
            prop_assert!(key.as_bytes() == expected.as_bytes());
        }
    }

    #[test]
    fn mutations_of_valid_commits_never_install_unauthenticated_state(index in any::<usize>(), mode in 0u8..3, byte in any::<u8>()) {
        let w = World::new(); let mut alice = w.device(1); let mut bob = w.device(2); let mut carol = w.device(3);
        let group = alice.create(&w, space(), GroupPolicy::default()); invite(&w, group, &mut alice, &mut bob);
        let (wire, header, consent) = invite(&w, group, &mut alice, &mut carol);
        let bytes = mutate(wire, index, mode, byte);
        let tx = bob.store.transaction(); let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        if let Ok(Processed::Commit(staged)) = group.process(&p, &bytes, &header, &w.validation()) {
            prop_assert_eq!(staged.summary().adds.len(), 1);
            prop_assert_eq!(staged.summary().adds[0].certificate.device, carol.certificate.device);
            group.merge(&p, *staged, &[consent], &w.validation(), |_| Ok(())).unwrap();
            let key = group.export_secret(&p, ExporterPurpose::SFrame, b"call or key id", &w.validation()).unwrap();
            let expected = alice.export(&w, group, ExporterPurpose::SFrame);
            prop_assert!(key.as_bytes() == expected.as_bytes());
        }
    }

    #[test]
    fn mutations_of_valid_application_frames_never_change_plaintext(index in any::<usize>(), mode in 0u8..3, byte in any::<u8>()) {
        let w = World::new(); let mut alice = w.device(1); let mut bob = w.device(2);
        let group = alice.create(&w, space(), GroupPolicy::default()); invite(&w, group, &mut alice, &mut bob);
        let (header, wire) = alice.encrypt(&w, group, b"authenticated content");
        let bytes = mutate(wire, index, mode, byte);
        let tx = bob.store.transaction(); let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        if let Ok(Processed::Application(message)) = group.process(&p, &bytes, &header, &w.validation()) {
            prop_assert_eq!(message.plaintext.as_slice(), b"authenticated content");
            prop_assert_eq!(message.aad, header.aad().unwrap());
        }
    }

    #[test]
    fn signed_keypackages_exercise_mutated_leaf_extension_payloads(index in any::<usize>(), mode in 0u8..3, byte in any::<u8>()) {
        let w = World::new(); let mut device = w.device(1);
        let extension = mutate(rtk_codec::to_vec(&w.supported).unwrap(), index, mode, byte);
        let p = Provider::new(&w.crypto, &mut device.rng, &device.store);
        let caps = mls::Capabilities::builder().ciphersuites(vec![mls::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519]).extensions(vec![mls::ExtensionType::Unknown(REQUIREMENTS_EXTENSION)]).build();
        let extensions = mls::Extensions::from_vec(vec![mls::Extension::Unknown(REQUIREMENTS_EXTENSION, mls::UnknownExtension(extension.clone()))]).unwrap();
        let bundle = mls::KeyPackage::builder().key_package_lifetime(mls::Lifetime::init(w.now.as_millis()/1000-60, w.now.as_millis()/1000+3600)).leaf_node_capabilities(caps).leaf_node_extensions(extensions).build(
            mls::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519, &p, &device.signer, mls::CredentialWithKey {
                credential: mls::BasicCredential::new(rtk_codec::to_vec(&device.certificate).unwrap()).into(), signature_key: device.certificate.device_key.to_bytes().to_vec().into()
            }).unwrap();
        let bytes = mls::MlsMessageOut::from(bundle.key_package().clone()).to_bytes().unwrap();
        if let Ok(kp) = KeyPackage::decode(&bytes, &p, &w.validation()) {
            prop_assert_eq!(kp.encode().unwrap(), bytes);
            let capabilities: std::collections::BTreeSet<CapabilityId> = rtk_codec::from_slice(&extension).unwrap();
            prop_assert!(rtk_proto::mandatory().all(|c| capabilities.contains(&c.capability_id())));
        }
    }

    #[test]
    fn signed_commits_exercise_mutated_group_context_payloads(index in any::<usize>(), mode in 0u8..3, byte in any::<u8>()) {
        let w = World::new(); let mut alice = w.device(1); let mut bob = w.device(2);
        let policy = GroupPolicy { required: ["register".parse().unwrap()].into(), ..Default::default() };
        let group = alice.create(&w, space(), policy.clone()); invite(&w, group, &mut alice, &mut bob);
        let payload = mutate(policy.encode().unwrap(), index, mode, byte);
        let header = alice.header(space());
        let tx = alice.store.transaction(); let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
        let mut raw = mls::MlsGroup::load(p.storage(), &mls::GroupId::from_slice(space().as_bytes())).unwrap().unwrap();
        raw.set_aad(header.aad().unwrap());
        let extensions = mls::Extensions::from_vec(vec![
            mls::Extension::Unknown(REQUIREMENTS_EXTENSION, mls::UnknownExtension(payload.clone())),
            mls::Extension::RequiredCapabilities(mls::RequiredCapabilitiesExtension::new(&[mls::ExtensionType::Unknown(REQUIREMENTS_EXTENSION)], &[], &[mls::CredentialType::Basic]))
        ]).unwrap();
        let (commit, _, _) = raw.update_group_context_extensions(&p, extensions, &alice.signer).unwrap();
        let bytes = commit.to_bytes().unwrap();
        let tx = bob.store.transaction(); let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        if let Ok(Processed::Commit(staged)) = group.process(&p, &bytes, &header, &w.validation()) {
            let expected = GroupPolicy::decode(&payload).unwrap();
            prop_assert_eq!(&staged.summary().policy, &expected);
            prop_assert_eq!(expected.profile, policy.profile);
            prop_assert_eq!(expected.membership, policy.membership);
            prop_assert!(policy.required.is_subset(&expected.required));
            group.merge(&p, *staged, &[], &w.validation(), |_| Ok(())).unwrap();
        }
    }
}
