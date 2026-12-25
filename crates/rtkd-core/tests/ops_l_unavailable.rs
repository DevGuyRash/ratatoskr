#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{LinkId, Outcome};
use support::{Daemon, outcome, page};

/// Missing assembly is not a PRD build gate and must not advertise an absent capability. Opening
/// needs no attached broker (the box is fetched from the URL's own origin), so a link this
/// endpoint holds no factor for is simply not found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_service_absence_is_target_unavailable_over_the_real_api() {
    let mut daemon = Daemon::start().await;
    outcome(
        daemon.call::<ops::LinkList>(&page(None, 10)).await,
        Outcome::TargetUnavailable,
    );
    let link = LinkId::from_bytes([71; 16]);
    outcome(
        daemon.call::<ops::LinkGet>(&LinkRequest { link }).await,
        Outcome::TargetUnavailable,
    );
    outcome(
        daemon
            .call::<ops::LinkOpen>(&LinkOpenRequest {
                credential_transfer: None,
                passphrase_transfer: None,
                link,
                capability_ref: None,
            })
            .await,
        Outcome::NotFound,
    );
    outcome(
        daemon
            .call::<ops::LinkRedeem>(&LinkOpenRequest {
                credential_transfer: None,
                passphrase_transfer: None,
                link,
                capability_ref: None,
            })
            .await,
        Outcome::NotFound,
    );
    outcome(
        daemon
            .call::<ops::LinkRevoke>(&LinkRevokeRequest {
                link,
                remove_guests: false,
            })
            .await,
        Outcome::TargetUnavailable,
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_run_still_requires_a_custodian_but_inventory_is_empty_without_handles() {
    let mut daemon = Daemon::start().await;
    let page = support::completed(daemon.call::<ops::SecretList>(&page(None, 10)).await);
    assert!(page.items.is_empty());
    outcome(
        daemon
            .call::<ops::Run>(&RunRequest {
                command: vec!["/usr/bin/true".into()],
                secrets: vec![],
                enforcement: rtk_types::EnforcementClass::X0,
                budget: None,
            })
            .await,
        Outcome::Malformed,
    );
    daemon.stop();
}
