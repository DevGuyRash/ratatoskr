#![allow(dead_code)]
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_types::{E3Stance, OpClass};
use rtk_wasm::*;
use std::collections::BTreeSet;
pub fn manifest(caps: impl IntoIterator<Item = Capability>) -> Manifest {
    Manifest {
        namespace: "test.example".into(),
        side: Side::Endpoint,
        capabilities: caps.into_iter().collect(),
        kinds: BTreeSet::new(),
        operations: vec![OperationDescriptor {
            name: "test.example.run".parse().unwrap(),
            export: "run".into(),
            arguments_schema: "{}".into(),
            required_rights: BTreeSet::new(),
            op_class: OpClass::Inform,
            effect_class: None,
            e3_stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            external_retention: None,
            approval_required: false,
            human_ceremony: false,
        }],
        state: None,
        reentrant: false,
        output_destinations: BTreeSet::new(),
        log_destinations: BTreeSet::new(),
    }
}
pub fn signer() -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([42; 32]), KeyClass::ReleaseSigner)
}
use rtk_types::{PrincipalId, RegistrationId, RequestId, SpaceId, Timestamp};
pub fn scope() -> InvocationScope {
    InvocationScope {
        space: SpaceId::from_bytes([1; 16]),
        principal: PrincipalId::from_bytes([2; 16]),
        request: RequestId::from_bytes([3; 16]),
        operation: "test.example.run".parse().unwrap(),
    }
}
pub fn compiled(host: &dyn ExtensionHost, m: Manifest, wat: &str) -> CompiledExtension {
    let key = signer();
    let text = if wat.contains("export \"health_check\"") {
        wat.to_owned()
    } else {
        format!(
            "{} (func (export \"health_check\") (result i32) i32.const 0))",
            wat.trim().strip_suffix(')').unwrap()
        )
    };
    let wasm = wat::parse_str(text).unwrap();
    let pin = rtk_crypto::sha256(&wasm);
    let placement = match m.side {
        Side::Broker => Placement::Broker,
        Side::Endpoint => Placement::Endpoint,
    };
    let p = ExtensionPackage::sign(m, wasm, &key).unwrap();
    host.compile(&p, &key.verifying_key(), pin, placement)
        .unwrap()
}
pub fn install(
    host: &dyn ExtensionHost,
    m: Manifest,
    wat: &str,
    budgets: Budgets,
) -> ExtensionInstance {
    ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(host, m, wat),
        Placement::Endpoint,
        budgets,
        HostServices::default(),
    )
    .unwrap()
}
pub fn authorize(instance: &ExtensionInstance, caps: impl IntoIterator<Item = Capability>) {
    let (a, grants) = grant_set(instance.generation().unwrap(), caps);
    for g in grants {
        instance.grant(&a, g).unwrap();
    }
}
pub fn grant_set(
    generation: rtk_types::Generation,
    caps: impl IntoIterator<Item = Capability>,
) -> (GrantAuthority, Vec<Grant>) {
    let s = scope();
    let caps: BTreeSet<_> = caps.into_iter().collect();
    let a = GrantAuthority {
        issuer: s.principal,
        space: s.space,
        principal: s.principal,
        operations: [s.operation.clone()].into(),
        capabilities: caps.clone(),
        expires_at: Timestamp::from_millis(u64::MAX),
    };
    let grants = caps
        .into_iter()
        .map(|capability| Grant {
            instance: RegistrationId::from_bytes([4; 16]),
            generation,
            space: s.space,
            principal: s.principal,
            operation: s.operation.clone(),
            capability,
            invocation: None,
            expires_at: a.expires_at,
        })
        .collect();
    (a, grants)
}
pub fn runtimes() -> Vec<Box<dyn ExtensionHost>> {
    #[allow(unused_mut)]
    let mut hosts: Vec<Box<dyn ExtensionHost>> = vec![Box::new(WasmiHost::new())];
    #[cfg(feature = "wasmtime")]
    hosts.push(Box::new(WasmtimeHost::new().unwrap()));
    hosts
}
pub fn module(imports: &[&str], body: &str) -> String {
    let imports = imports
        .iter()
        .map(|s| format!("(import \"rtk\" \"{s}\" (func ${s} (param i64 i64 i64) (result i64)))"))
        .collect::<String>();
    format!(
        "(module {imports} (memory (export \"memory\") 1) (data (i32.const 0) \"hello\\00\\1b\") (func (export \"run\") (result i32) {body}) (func (export \"health_check\") (result i32) i32.const 0))"
    )
}
