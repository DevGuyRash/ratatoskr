mod common;
use common::*;
use proptest::prelude::*;
use rtk_mls::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn arbitrary_mls_policy_keypackage_and_welcome_input_never_panics(bytes in proptest::collection::vec(any::<u8>(),0..2048)) {
        let _=Envelope::decode(&bytes);
        let _=Group::welcome_recipient(&bytes);
        if let Ok(policy)=GroupPolicy::decode(&bytes) {prop_assert_eq!(policy.encode().unwrap(),bytes.clone());}
        let w=World::new();let mut alice=w.device(1);let mut bob=w.device(2);
        let group=alice.create(&w,space(),GroupPolicy::default());let header=alice.header(space());
        let kp=bob.key_package(&w);let consent=bob.consent(&w,&kp,space(),alice.certificate.principal);
        let tx=bob.store.transaction();let p=Provider::new(&w.crypto,&mut bob.rng,&tx);
        if let Ok(kp)=KeyPackage::decode(&bytes,&p,&w.validation()) {prop_assert_eq!(kp.encode().unwrap(),bytes.clone());}
        let _=Group::join(&p,&bytes,&consent,&GroupPolicy::default(),&w.validation(),|_|Ok(()));
        let tx=alice.store.transaction();let p=Provider::new(&w.crypto,&mut alice.rng,&tx);
        let _=group.process(&p,&bytes,&header,&w.validation());
    }
    #[test]
    fn keypackage_mutations_preserve_exact_encoding_if_accepted(offset in any::<usize>(), value in any::<u8>()) {
        let w=World::new();let mut device=w.device(1);let kp=device.key_package(&w);
        let mut bytes=kp.encode().unwrap();let index=offset%bytes.len();bytes[index]=value;
        let p=Provider::new(&w.crypto,&mut device.rng,&device.store);
        if let Ok(parsed)=KeyPackage::decode(&bytes,&p,&w.validation()){prop_assert_eq!(parsed.encode().unwrap(),bytes);}
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn authenticated_keypackages_with_arbitrary_credential_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        use openmls::prelude as mls;
        let w=World::new();let mut device=w.device(1);
        let p=Provider::new(&w.crypto,&mut device.rng,&device.store);
        let caps=mls::Capabilities::builder().ciphersuites(vec![mls::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519])
            .extensions(vec![mls::ExtensionType::Unknown(REQUIREMENTS_EXTENSION)]).build();
        let exts=mls::Extensions::from_vec(vec![mls::Extension::Unknown(REQUIREMENTS_EXTENSION,
            mls::UnknownExtension(rtk_codec::to_vec(&w.supported).unwrap()))]).unwrap();
        let bundle=mls::KeyPackage::builder().key_package_lifetime(mls::Lifetime::init(w.now.as_millis()/1000-60,w.now.as_millis()/1000+3600))
            .leaf_node_capabilities(caps).leaf_node_extensions(exts).build(mls::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                &p,&device.signer,mls::CredentialWithKey {credential:mls::BasicCredential::new(bytes).into(),
                    signature_key:device.certificate.device_key.to_bytes().to_vec().into()}).unwrap();
        let wire=mls::MlsMessageOut::from(bundle.key_package().clone()).to_bytes().unwrap();
        prop_assert!(KeyPackage::decode(&wire,&p,&w.validation()).is_err());
    }
}
