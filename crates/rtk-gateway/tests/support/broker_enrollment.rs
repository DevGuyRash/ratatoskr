//! Enrollment and monitoring against the gateway's member-operated log (PRD §4.3, §7.6).
use crate::{
    common::{Env, TestBroker},
    sdk,
};
use rtk_sdk::provision::Connection;
use rtk_types::KeyCustody;

pub fn connection(env: &Env, broker: &TestBroker, pki: &sdk::Pki) -> Connection {
    let mut connection = pki.connection(broker.addr, env.ca.cert_der().to_vec());
    connection.kt = rtk_sdk::KtTrust {
        origin: rtk_broker::KT_ORIGIN.into(),
        log_key: broker.kt_log.clone(),
        vrf: broker.kt_vrf,
        witnesses: rtk_broker::BrokerKeys::from_seed(&env.seed, rtk_broker::KT_KEY_NAME)
            .unwrap()
            .member_operated_witnesses()
            .unwrap(),
    };
    connection
}

pub async fn enroll(
    broker: &TestBroker,
    pki: &sdk::Pki,
    connection: &Connection,
    seed: u64,
    custody: KeyCustody,
) -> sdk::Member {
    let mut member = sdk::Member::enroll_unpublished(
        pki,
        seed,
        rtk_proto::PrincipalKind::Human,
        custody,
        false,
        Some(connection.kt.clone()),
    )
    .await;
    let endpoint = &member.endpoint;
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(member.principal),
            rtk_sdk::local_broker::endpoint_entry(endpoint)
                .await
                .unwrap(),
        )
        .await;
    let source = connection.kt_source(pki.clock.clone()).unwrap();
    endpoint
        .refresh_principal_kt(&source, member.principal)
        .await
        .unwrap();
    member.facts = endpoint.identity_facts(member.principal).await.unwrap();
    pki.install_posture(endpoint).await;
    endpoint.apply_feeds(pki.feeds_without_kt(1)).await.unwrap();
    let status = endpoint
        .refresh_transparency(&source.network, &source.broker, None)
        .await
        .unwrap();
    assert_eq!(status.state, rtk_sdk::MonitorState::Fresh);
    sdk::configure_default_consent(pki, endpoint, member.principal).await;
    member
}
