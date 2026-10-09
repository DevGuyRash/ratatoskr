//! Untrusted file/QR bytes reach the public import boundaries without panics or partial state.
mod common;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

#[test]
fn arbitrary_bundle_and_qr_inputs_remain_bounded_and_do_not_create_spaces() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pki = common::system_pki();
    let member = runtime.block_on(common::Member::enroll(
        &pki,
        6801,
        rtk_proto::PrincipalKind::Human,
    ));
    let mut runner = TestRunner::new(Config {
        cases: 128,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&proptest::collection::vec(any::<u8>(), 0..8192), |bytes| {
            runtime.block_on(async {
                let mut receiver = rtk_sdk::QrReceiver::new(member.endpoint.clone());
                assert!(member.endpoint.import_bundle(bytes.clone()).await.is_err());
                let _ = receiver.scan(&bytes).await;
                assert!(member.endpoint.spaces().await.unwrap().is_empty());
            });
            Ok(())
        })
        .unwrap();
}

proptest::proptest! {
    #[test]
    fn outbound_argument_envelopes_are_total(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..8192)) {
        let _=rtk_sdk::OutboundEvent::decode_arguments(&bytes);
    }
}
