mod common;
use common::*;
use proptest::prelude::*;
use rtk_crypto::sha256;
use rtk_types::{EffectClass, Generation, HasOutcome, Outcome, RegistrationId};
use rtk_wasm::*;
use zeroize::Zeroizing;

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
fn registries_are_namespaced_complete_and_deny_undeclared_kinds() {
    let mut m = manifest([]);
    m.kinds.insert("test.example.notice".parse().unwrap());
    let mut registry = ExtensionRegistry::default();
    let id = RegistrationId::from_bytes([1; 16]);
    registry.register(id, &m).unwrap();
    let op = registry
        .operation(&"test.example.run".parse().unwrap())
        .unwrap();
    assert_eq!(op.effective_class(), EffectClass::E3);
    registry
        .kind(&"test.example.notice".parse().unwrap())
        .unwrap();
    assert_eq!(
        registry
            .kind(&"test.example.unknown".parse().unwrap())
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    m.operations[0].name = "another.run".parse().unwrap();
    assert!(registry.register(id, &m).is_err());
    assert!(
        registry
            .register(RegistrationId::from_bytes([2; 16]), &manifest([]))
            .is_err()
    );
    registry.remove(id);
    assert!(
        registry
            .operation(&"test.example.run".parse().unwrap())
            .is_err()
    );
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
#[test]
fn stale_handles_cannot_survive_close_revocation_or_rollback() {
    let id = RegistrationId::from_bytes([1; 16]);
    let mut t = HandleTable::new(id, Generation(1), 4);
    let first = t
        .insert(
            Capability::Resources,
            Resource::Buffer(Zeroizing::new(vec![1])),
        )
        .unwrap();
    t.remove(first).unwrap();
    let second = t
        .insert(
            Capability::Resources,
            Resource::Buffer(Zeroizing::new(vec![2])),
        )
        .unwrap();
    assert_ne!(first, second);
    assert!(t.get(first).is_err());
    t.revoke_capability(&Capability::Resources);
    assert!(t.get(second).is_err());
    let timer = t
        .insert(
            Capability::Timer,
            Resource::Timer(rtk_types::DurationMs::from_millis(1)),
        )
        .unwrap();
    t.advance(Generation(2)).unwrap();
    t.advance(Generation(3)).unwrap();
    assert_eq!(t.get(timer).err().unwrap().outcome(), Outcome::Fenced);
    assert!(t.advance(Generation(1)).is_err());
    assert!(t.is_empty());
}
proptest! {
    #[test]
    fn namespace_parser_and_manifest_validation_are_bounded(namespace in ".{0,256}") {
        let mut m=manifest([]); m.namespace=namespace; let _=m.validate();
    }
}
