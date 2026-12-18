//! An author's consent projections keep their generations in order when a second is published
//! before the first is sequenced, and neither leaves the author's later sends waiting (PRD §12.9,
//! §8.8): a repeated generation is refused by every member as a regression, so the endpoint's own
//! entry for it would otherwise never settle and would hold up every send behind it.
mod common;

use common::{Member, WAIT};
use rtk_proto::{DerivativeValue, PrincipalKind};
use rtk_sdk::{BrokerClient, SpaceKind};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_projections_published_before_either_is_sequenced_both_land_and_later_sends_go_out() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 41, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    // Both are queued while the endpoint is offline, so neither is sequenced before the other is
    // published. Narrowing needs no ceremony.
    let first = member
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let second = member
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(first, WAIT).await.unwrap();
    client.wait_accepted(second, WAIT).await.unwrap();
    let later = member
        .endpoint
        .send_text(space, thread, "after the projections".into())
        .await
        .unwrap();
    client.wait_accepted(later, WAIT).await.unwrap();
    client.close().await;
}
