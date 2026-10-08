use rtk_api::dto::Rce;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn requests() -> BTreeMap<String, Value> {
    let mut requests: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("../golden/requests.json")).unwrap();
    // Reuse public protocol artifacts rather than maintaining a second encoding/signature fixture.
    let line = include_str!("../../../rtk-proto/tests/golden/vectors.txt")
        .lines()
        .find(|l| l.starts_with("device-certificate-device "))
        .unwrap();
    let bytes = data_encoding::HEXLOWER
        .decode(line.split_once(' ').unwrap().1.as_bytes())
        .unwrap();
    let certificate: rtk_proto::Signed<rtk_proto::DeviceCertificate> =
        rtk_codec::from_slice(&bytes).unwrap();
    requests.get_mut("webhook.rotate").unwrap()["key"] = json!(
        Rce::new(&rtk_proto::KeyMaterial::Ed25519(
            certificate.statement.device_key
        ))
        .unwrap()
    );
    requests.get_mut("grant.revoke").unwrap()["capability_ref"] =
        json!(Rce::new(&rtk_proto::CapabilityRef(vec![1, 2, 3])).unwrap());
    requests.get_mut("locator.resolve").unwrap()["locator"] = json!(
        Rce::new(&rtk_proto::Locator {
            key_id: rtk_proto::LocatorKeyId([1; 16]),
            sealed: vec![2, 3]
        })
        .unwrap()
    );
    requests
}
