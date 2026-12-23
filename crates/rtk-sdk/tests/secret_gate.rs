//! The gate facts the endpoint reports for a custodian's decision on a secret (§7.11): the
//! right in the space's current policy, an andon in force (§14.5), and whether the registry
//! entries the right authorizes need a named approval (§6.9). They are reported as found, never
//! asserted, and `require` refuses on any of them where a surface decides first.
mod common;

use common::{Member, WAIT};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{AndonScope, BrokerClient, SpaceKind};
use rtk_types::{HasOutcome, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_facts_are_reported_as_found() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 3611, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    alice.endpoint.apply_feeds(pki.feeds(1)).await.unwrap();
    let before = alice.endpoint.space_info(space).await.unwrap();

    // The creator of a group space holds no secret right there.
    let state = alice
        .endpoint
        .secret_gate_state(space, "secret:use".into())
        .await
        .unwrap();
    assert!(!state.authority_allowed);
    assert!(state.andon_clear && state.approvals_satisfied);
    assert_eq!(
        state.require().unwrap_err().outcome(),
        Outcome::PolicyDenied
    );

    assert!(matches!(
        alice.endpoint.secret_use_state(space, rtk_types::SecretHandleId::from_bytes([71; 16]), alice.principal).await,
        Err(error) if error.outcome() == Outcome::PolicyDenied
    ));

    // `spend` authorizes an operation whose registry entry needs a named approval.
    let state = alice
        .endpoint
        .secret_gate_state(space, "spend".into())
        .await
        .unwrap();
    assert!(!state.approvals_satisfied);
    assert_eq!(
        state.require().unwrap_err().outcome(),
        Outcome::PolicyDenied
    );

    // The owner holds `andon`; once the andon is in force it is reported as such.
    let state = alice
        .endpoint
        .secret_gate_state(space, "andon".into())
        .await
        .unwrap();
    assert!(state.authority_allowed && state.andon_clear && state.approvals_satisfied);
    state.require().unwrap();
    let control = alice
        .endpoint
        .andon(
            space,
            AndonScope::Space,
            rtk_proto::AndonControl::PauseDispatch,
            true,
        )
        .await
        .unwrap();
    let accepted = client.wait_accepted(control, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        !alice.endpoint.andons(space).await.unwrap().is_empty()
    })
    .await;
    let position = alice.endpoint.space_position(space).await.unwrap();
    assert_eq!(position.main_thread, before.main_thread);
    assert!(position.cursor > before.cursor && position.cursor >= accepted);
    alice.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    let state = alice
        .endpoint
        .secret_gate_state(space, "andon".into())
        .await
        .unwrap();
    assert!(state.authority_allowed && !state.andon_clear);
    assert_eq!(
        state.require().unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    client.close().await;
}
