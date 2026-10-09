//! The endpoint uses the current labels evaluator with authenticated evidence (§3.4–§3.6).
mod common;
use common::{Member, WAIT};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{AuthorityRules, BrokerClient, SpaceKind};
use rtk_types::{ConfidentialityLabel, HasOutcome, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_endpoint_label_tracks_witnessed_kt_and_current_host_export_policy() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7601, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        ConfidentialityLabel::Sealed,
        "a broker feed head supplies no independent-witness evidence"
    );
    alice
        .endpoint
        .verify_client_release(
            common::release::trust(),
            common::release::update(1, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(alice.facts.kt[0].checkpoint.clone(), Vec::new())
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        ConfidentialityLabel::HostConfidential
    );
    let team = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .publish_authority(
                team,
                alice.principal,
                AuthorityRules {
                    host_exports: true,
                    ..Default::default()
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "the Team template's host-confidential floor cannot be relaxed by a host export grant"
    );
    let id = alice
        .endpoint
        .publish_authority(
            space,
            alice.principal,
            AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    assert!(
        info.label_text.contains("host-readable exports"),
        "the current host-readable path must be explained"
    );
    client.close().await;
}
