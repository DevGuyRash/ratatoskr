//! PRD §4.2. Endpoint enrollment anchored to the standalone broker test process.
use super::{common, sdk};

/// Match the endpoint fixture's trust anchors to the actual broker process (§4.2).
pub fn broker_pki(env: &common::Env) -> (sdk::Pki, rtk_broker::TrustAnchor) {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey};
    let mut pki = sdk::system_pki();
    let mut signing_seed = zeroize::Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &env.seed,
        b"ratatoskr.broker.signing",
        &mut *signing_seed,
    )
    .unwrap();
    pki.broker = SigningKey::generate(&mut SeededRng::from_seed(*signing_seed), KeyClass::Broker);
    assert_eq!(
        pki.broker.verifying_key(),
        rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt")
            .unwrap()
            .verifying_key(),
    );
    let anchor = rtk_broker::TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
        generation: 0,
        signers: None,
    };
    (pki, anchor)
}

/// Use the broker binding's frame limits on both sides, as the native
/// endpoint and gateway do. The webhook response-body ceiling is separate.
pub fn connector(
    network: rtk_net::Network,
    address: std::net::SocketAddr,
) -> rtk_sdk::WssConnector {
    rtk_sdk::WssConnector::new(
        network,
        rtk_net::Destination::parse(&format!("wss://{address}/v1/ws")).unwrap(),
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    )
}
