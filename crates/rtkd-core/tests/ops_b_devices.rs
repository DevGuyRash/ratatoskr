#![cfg(unix)]

#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops::*};
use rtk_types::{DeviceId, Outcome, PrincipalId};
use support::{Daemon, completed, outcome};

#[tokio::test]
async fn device_reads_are_limited_to_the_assembled_local_device_set() {
    let daemon = Daemon::start().await;
    let up = daemon.up().await;

    let own = completed(
        daemon
            .call::<DeviceList>(&PrincipalPageRequest {
                principal: up.principal,
                cursor: None,
                limit: 10,
            })
            .await,
    );
    assert_eq!(own.items.len(), 1);
    assert_eq!(
        own.items[0].certificate.decode().unwrap().statement.device,
        up.device
    );
    assert!(
        completed(
            daemon
                .call::<DeviceList>(&PrincipalPageRequest {
                    principal: up.principal,
                    cursor: Some("1".into()),
                    limit: 10,
                })
                .await,
        )
        .items
        .is_empty()
    );

    let other = PrincipalId::from_bytes([0x91; 16]);
    outcome(
        daemon
            .call::<DeviceList>(&PrincipalPageRequest {
                principal: other,
                cursor: None,
                limit: 10,
            })
            .await,
        Outcome::TargetUnavailable,
    );
    outcome(
        daemon
            .call::<DeviceGet>(&DeviceRequest {
                device: DeviceId::from_bytes([0x92; 16]),
            })
            .await,
        Outcome::TargetUnavailable,
    );
    outcome(
        daemon
            .call::<DeviceList>(&PrincipalPageRequest {
                principal: up.principal,
                cursor: Some("bad".into()),
                limit: 10,
            })
            .await,
        Outcome::Malformed,
    );
}
