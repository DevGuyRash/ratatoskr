mod common;
use common::*;
use proptest::prelude::*;
use rtk_crypto::sha256;
use rtk_types::{EffectClass, HasOutcome, Outcome};
use rtk_wasm::*;

#[test]
fn signed_manifest_and_module_are_both_pinned() {
    let key = signer();
    let mut p =
        ExtensionPackage::sign(manifest([]), wat::parse_str("(module)").unwrap(), &key).unwrap();
    let pin = sha256(&p.wasm);
    p.verify(&key.verifying_key(), pin).unwrap();
    p.manifest.reentrant = true;
    assert_eq!(
        p.verify(&key.verifying_key(), pin).unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    p.manifest.reentrant = false;
    p.wasm.push(0);
    assert_eq!(
        p.verify(&key.verifying_key(), pin).unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
}
#[test]
fn manifest_descriptors_are_namespaced_and_default_to_e3() {
    let mut m = manifest([]);
    m.validate().unwrap();
    assert_eq!(
        m.operation(&"test.example.run".parse().unwrap())
            .unwrap()
            .effective_class(),
        EffectClass::E3
    );
    assert_eq!(
        m.operation(&"test.example.unknown".parse().unwrap())
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    // A completion contract names only statuses that say the sink accepted the request.
    m.operations[0].completion = [200, 204].into();
    m.validate().unwrap();
    for status in [199, 300, 404, 503] {
        m.operations[0].completion = [status].into();
        assert!(m.validate().is_err(), "{status}");
    }
    // An at-least-once operation retries what is ambiguous, so it must say what is done.
    m.operations[0].effect_class = Some(EffectClass::E3);
    m.operations[0].e3_stance = rtk_types::E3Stance::AtLeastOnce;
    m.operations[0].duplicate_tolerant = true;
    m.operations[0].completion = [200].into();
    m.validate().unwrap();
    m.operations[0].completion.clear();
    assert!(m.validate().is_err(), "at-least-once without a contract");
    m.operations[0].e3_stance = rtk_types::E3Stance::AtMostOnce;
    m.operations[0].name = "another.run".parse().unwrap();
    assert!(m.validate().is_err());
}
/// PRD §10.2: E2 is a contract of the system that is called. An operation that does not say how long
/// it keeps a key and where the outcome is looked up is not E2.
#[test]
fn an_e2_operation_names_its_retention_and_its_lookup() {
    let mut m = manifest([]);
    let operation = |m: &mut Manifest, retention, lookup: Option<&str>| {
        m.operations[0].effect_class = Some(EffectClass::E2);
        m.operations[0].external_retention = retention;
        m.operations[0].outcome_lookup = lookup.map(str::to_owned);
    };
    let month = Some(rtk_types::DurationMs::from_days(30));
    for lookup in [
        "https://sink.example/outcome/",
        "https://sink.example:8443/outcome?key=",
    ] {
        operation(&mut m, month, Some(lookup));
        m.validate().unwrap();
    }
    for lookup in [
        None,
        Some("http://sink.example/outcome/"),
        Some("https://sink.example"),
        Some("https://sink.example/outcome#"),
        Some("https://user@sink.example/outcome/"),
        Some(""),
    ] {
        operation(&mut m, month, lookup);
        assert!(m.validate().is_err(), "{lookup:?}");
    }
    let lookup = Some("https://sink.example/outcome/");
    operation(&mut m, None, lookup);
    assert!(m.validate().is_err(), "no retention");
    // At-least-once is a stance of E3, and only E2 looks anything up.
    operation(&mut m, month, lookup);
    m.operations[0].duplicate_tolerant = true;
    m.operations[0].completion = [200].into();
    m.operations[0].e3_stance = rtk_types::E3Stance::AtLeastOnce;
    assert!(m.validate().is_err(), "E2 at-least-once");
    m.operations[0].e3_stance = rtk_types::E3Stance::AtMostOnce;
    m.validate().unwrap();
    m.operations[0].effect_class = None;
    assert!(m.validate().is_err(), "a lookup without E2");
}
#[test]
fn broker_cannot_declare_plaintext_and_egress_is_explicit() {
    let mut m = manifest([Capability::Plaintext]);
    m.side = Side::Broker;
    assert_eq!(m.validate().unwrap_err().outcome(), Outcome::PolicyDenied);
    let mut m = manifest([]);
    m.log_destinations.insert("logs.example".into());
    assert!(m.validate().is_err());
    m.capabilities.insert(Capability::Log);
    m.validate().unwrap();
    assert!(m.has_egress());
}
proptest! {
    #[test]
    fn namespace_parser_and_manifest_validation_are_bounded(namespace in ".{0,256}") {
        let mut m=manifest([]); m.namespace=namespace; let _=m.validate();
    }
}

#[test]
fn all_in_process_egress_is_rejected_before_runtime_parsing() {
    for host in runtimes() {
        for (side, placement, caps) in [
            (
                Side::Broker,
                Placement::Broker,
                vec![Capability::Network {
                    origin: "https://example.com".into(),
                }],
            ),
            (
                Side::Endpoint,
                Placement::Endpoint,
                vec![Capability::Plaintext, Capability::Output],
            ),
        ] {
            let mut m = manifest(caps);
            m.side = side;
            assert!(m.has_egress());
            let package = ExtensionPackage::sign(m, vec![1, 2, 3], &signer()).unwrap();
            assert_eq!(
                host.compile(
                    &package,
                    &signer().verifying_key(),
                    sha256(&package.wasm),
                    placement
                )
                .err()
                .unwrap()
                .outcome(),
                Outcome::CapabilityAbsent
            );
        }
    }
}
