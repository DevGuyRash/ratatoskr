//! Public broker and sealed group for the R1 process and native service journeys (§7.11, §17.5).
use crate::{common::*, sdk};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::{DerivativeValue, PrincipalKind};
use rtk_sdk::{BrokerClient, SpaceKind, services::custodian};
use rtk_types::{CustodianClass, KeyCustody, SpaceId};
use std::sync::Arc;

pub struct Group {
    pub broker: TestBroker,
    pub pki: sdk::Pki,
    pub member: sdk::Member,
    pub client: BrokerClient,
    pub space: SpaceId,
}

fn connector(env: &Env, broker: &TestBroker, pki: &sdk::Pki) -> rtk_sdk::WssConnector {
    rtk_sdk::WssConnector::new(
        sdk::loopback_network(&env.ca, pki.clock.clone(), &[broker.addr.port()]),
        rtk_net::Destination::parse(&format!("wss://{}/v1/ws", broker.addr)).unwrap(),
        // The frames of a session, as the shipped programs take them.
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    )
}

pub async fn start(env: &mut Env) -> Group {
    env.seed = [19; 32];
    let mut pki = sdk::system_pki();
    let mut seed = [0; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &env.seed,
        b"ratatoskr.broker.signing",
        &mut seed,
    )
    .unwrap();
    pki.broker = SigningKey::generate(&mut SeededRng::from_seed(seed), KeyClass::Broker);
    let broker = env
        .start(Start {
            trust: Some(vec![rtk_broker::TrustAnchor {
                org: pki.org,
                root: pki.root.verifying_key(),
                authorities: vec![pki.authority_cert.clone()],
                namespace: None,
                probationary: false,
                generation: 0,
                signers: Some(pki.signers()),
            }]),
            ..Default::default()
        })
        .await;
    let operator: rtk_types::OperatingParty = "gateway test operator".parse().unwrap();
    let member = sdk::Member::enroll_with_custody(
        &pki,
        815,
        PrincipalKind::Human,
        pki.feeds(1),
        KeyCustody::OperatedBy(operator),
    )
    .await;
    let identity = member.endpoint.identity().await.unwrap();
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(member.principal),
            rtk_kt::KtEntry {
                principal: member.principal,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
        )
        .await;
    let mut template = pki.template(rtk_policy::SpaceTemplate::Team);
    // Delegate-owned fetch services below have unknown placement. This ordinary private
    // sealed group explicitly permits host exports; it does not claim host confidentiality.
    template.policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    let template = template.sign(&pki.release).unwrap();
    let space = member
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    let client =
        BrokerClient::start_bootstrap(member.endpoint.clone(), connector(env, &broker, &pki));
    assert_eq!(pki.broker.verifying_key(), broker.key);
    client
        .connected(WAIT)
        .await
        .unwrap_or_else(|e| panic!("broker session {e}; {:?}", *client.status().borrow()));
    member.endpoint.publish_space(&client, space).await.unwrap();
    client.flush();
    let export = member
        .endpoint
        .publish_authority(
            space,
            member.principal,
            rtk_sdk::AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(export, WAIT).await.unwrap();

    Group {
        broker,
        pki,
        member,
        client,
        space,
    }
}

pub async fn enroll(
    env: &Env,
    broker: &TestBroker,
    pki: &sdk::Pki,
    member: &sdk::Member,
    client: &BrokerClient,
    space: SpaceId,
    author: &sdk::Member,
) -> BrokerClient {
    let identity = author.endpoint.identity().await.unwrap();
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(author.principal),
            rtk_kt::KtEntry {
                principal: author.principal,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
        )
        .await;
    sdk::introduce(member, author).await;
    let connection =
        BrokerClient::start_gateway(author.endpoint.clone(), connector(env, broker, pki));
    connection.connected(WAIT).await.unwrap();
    sdk::join(pki, member, client, author, space).await;
    let consent = author
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Allow)
        .await
        .unwrap();
    connection.wait_accepted(consent, WAIT).await.unwrap();
    connection
}

pub async fn allow_gifts(
    member: &sdk::Member,
    client: &BrokerClient,
    space: SpaceId,
    sender: &sdk::Member,
) {
    for (principal, right) in [
        (member.principal, "secret:use"),
        (sender.principal, "secret:create"),
    ] {
        let view = member
            .endpoint
            .authority_view(space, principal)
            .await
            .unwrap();
        let mut held = view.rights;
        held.insert(rtk_policy::Right::new(right).unwrap());
        let write = member
            .endpoint
            .publish_authority(
                space,
                principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(held),
                    ..view.rules
                },
            )
            .await
            .unwrap();
        client.wait_accepted(write, WAIT).await.unwrap();
    }
    member
        .endpoint
        .publish_managed_policy(client, space)
        .await
        .unwrap();
}

/// Only the sender's co-located creator takes the recipient key named by
/// its endpoint (§7.11). The gateway's peer is a separate, verified custodian.
pub fn creator(pki: &sdk::Pki, files: &std::path::Path) -> custodian::CustodianConfig {
    custodian::CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: custodian::StoreConfig::Sqlite(files.join("creator.db")),
        key_store: Arc::new(rtk_crypto::MemoryKeyStore::new()),
        clock: pki.clock.clone(),
        compute: pki.pool.clone(),
        network: None,
        conformance: custodian::ConformanceInput {
            issued_at: pki.now(),
            build_digest: [7; 32],
            constructions: vec!["creator".into()],
            facts: rtk_sdk::services::custody::Conformance {
                claimed: CustodianClass::Sc3,
                signed_build_statement: false,
                kt_digest_bound: false,
                every_construction_listed: false,
                reproducible_harness_pass: false,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
        },
        cells: custodian::CellBackend::Unavailable,
        rng: Box::new(rtk_crypto::OsRng),
        gate_minted_lifetime: custodian::CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        reviewed_adapters: Default::default(),
    }
}
