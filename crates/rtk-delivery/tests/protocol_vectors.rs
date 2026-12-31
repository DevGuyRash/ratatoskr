mod common;
use common::*;
use rtk_delivery::*;
use rtk_types::*;
fn hex(bytes: Vec<u8>) -> String {
    bytes.into_iter().map(|b| format!("{b:02x}")).collect()
}
#[test]
fn succession_rce_golden() {
    let s = SuccessionStatement {
        selection: None,
        space: s(1),
        new_broker: rtk_proto::BrokerId([2; 32]),
        generation: Generation(3),
        anchor: Anchor {
            seq: Seq(4),
            hash: [5; 32],
        },
    };
    assert_eq!(
        hex(rtk_codec::to_vec(&s).unwrap()),
        include_str!("golden/succession.hex").trim()
    );
}
#[test]
fn acceptance_rce_golden() {
    let a = AcceptanceStatement {
        request: r(1),
        generation: Generation(2),
        authority: p(3),
        evidence: vec![AcceptanceEvidence::ArtifactHash([4; 32])],
        at: t(5),
    };
    assert_eq!(
        hex(rtk_codec::to_vec(&a).unwrap()),
        include_str!("golden/acceptance.hex").trim()
    );
}
