#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{LinkId, Outcome};
use support::{Daemon, outcome, page};

/// Missing assembly is not a PRD build gate and must not advertise an absent capability.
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
                link,
                capability_ref: None,
            })
            .await,
        Outcome::TargetUnavailable,
    );
    outcome(
        daemon
            .call::<ops::LinkRedeem>(&LinkOpenRequest {
                link,
                capability_ref: None,
            })
            .await,
        Outcome::TargetUnavailable,
    );
    outcome(
        daemon.call::<ops::LinkRevoke>(&LinkRequest { link }).await,
        Outcome::TargetUnavailable,
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custodian_assembly_absence_is_not_reported_as_a_build_gate() {
    let mut daemon = Daemon::start().await;
    outcome(
        daemon.call::<ops::SecretList>(&page(None, 10)).await,
        Outcome::TargetUnavailable,
    );
    outcome(
        daemon
            .call::<ops::Run>(&RunRequest {
                command: vec!["/usr/bin/true".into()],
                secrets: vec![],
                enforcement: rtk_types::EnforcementClass::X0,
            })
            .await,
        Outcome::TargetUnavailable,
    );
    daemon.stop();
}
