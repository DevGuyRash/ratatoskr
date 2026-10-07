#![allow(dead_code)]
use std::collections::BTreeSet;
use rtk_crypto::{SigningKey, SeededRng, KeyClass};
use rtk_types::{E3Stance, OpClass};
use rtk_wasm::*;
pub fn manifest(caps: impl IntoIterator<Item=Capability>) -> Manifest {
    Manifest { namespace:"test.example".into(), side:Side::Endpoint, capabilities:caps.into_iter().collect(), kinds:BTreeSet::new(), operations:vec![OperationDescriptor { name:"test.example.run".parse().unwrap(), export:"run".into(), arguments_schema:"{}".into(), required_rights:BTreeSet::new(), op_class:OpClass::Inform, effect_class:None, e3_stance:E3Stance::AtMostOnce, duplicate_tolerant:false, external_retention:None, approval_required:false, human_ceremony:false }], state:None, reentrant:false, output_destinations:BTreeSet::new(), log_destinations:BTreeSet::new() }
}
pub fn signer() -> SigningKey { SigningKey::generate(&mut SeededRng::from_seed([42;32]),KeyClass::ReleaseSigner) }
