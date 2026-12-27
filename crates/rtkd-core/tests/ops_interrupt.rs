#![cfg(unix)]
//! Cooperative interrupts through the public operations and a running agent (§11.2, §14.6).
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod support;

use api::{Api, completed};
use rtk_api::{dto::*, ops};
use rtk_delivery::{InterruptState, SafetyCommand};
use rtk_types::{DurationMs, HasOutcome, Outcome, WakeLevel};
use support::{Fixture, WAIT, admit, until};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_running_target_can_report_its_safe_point_or_inability() {
    let f = Fixture::with_members(3).await;
    let (sender, worker, other) = (&f.members[0], &f.members[1], &f.members[2]);
    let space = f.space;
    admit(sender, other, worker, space).await;
    // Automation stays paused until the worker acknowledges the new audience (§20).
    worker
        .endpoint()
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let a = Api::start(f.dirs[0].path(), sender.clone()).await;
    let b = Api::start(f.dirs[1].path(), worker.clone()).await;
    let client = sender.sequencer().await.unwrap();
    let sdk = sender.endpoint();
    let target = worker.principal();
    let mut rights = sdk
        .authority_view(space, sender.principal())
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("interrupt").unwrap());
    // Quiet hours below permit an ordinary urgent wake, which needs its own right.
    rights.insert(rtk_policy::Right::new("wake:urgent").unwrap());
    let id = sdk
        .publish_authority(
            space,
            sender.principal(),
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    until(async || sdk.align_broker_rights(&client, space).await.is_ok()).await;
    // The permanent "interrupt" spelling survives an unrelated role ending.
    let end = sdk.now().saturating_add(DurationMs::from_secs(8));
    let temporary = rtk_sdk::RoleWrite {
        role: "temporary".into(),
        expected: rtk_types::Generation(0),
        rights: [rtk_policy::Right::new("send").unwrap()].into(),
        constraints: Default::default(),
        holders: [sender.principal()].into(),
        parents: vec![],
        expires: Some(end),
        reason: "temporary posting duty".into(),
        stop: Default::default(),
    };
    let id = sdk
        .write_role(space, temporary, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    sdk.align_broker_rights(&client, space).await.unwrap();
    assert!(sdk.now() < end);
    until(async || sdk.now() >= end).await;
    worker.endpoint().set_wake_ceiling(WakeLevel::Interrupt);
    other.endpoint().set_wake_ceiling(WakeLevel::Interrupt);

    // Leave the first turn in progress while taking further notifications at tool boundaries.
    let mut work = rtk_sdk::Compose::new(
        space,
        sdk.space_info(space).await.unwrap().main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "work".into(),
            supersedes: None,
        }),
    );
    work.wake = WakeLevel::Normal;
    work.wake_targets.insert(target);
    let id = sdk.send(work).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let original = sdk.sent_ref(id).await.unwrap();
    until(async || {
        worker
            .endpoint()
            .inbox_entry(original)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let (running, work) = worker
        .endpoint()
        .prepare_activation(1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(work[0].message, original);
    worker
        .endpoint()
        .start_activation(running, vec![])
        .await
        .unwrap();

    for cannot in [false, true] {
        let result = completed(
            a.call::<ops::Interrupt>(&InterruptRequest {
                space,
                target,
                interrupt: rtk_proto::InterruptPayload {
                    reason: "yield at the next boundary".into(),
                    request: None,
                    deadline: sdk.now().saturating_add(DurationMs::from_mins(2)),
                },
            })
            .await,
        );
        assert_eq!(result.granted, WakeLevel::Interrupt);
        let interrupt = result.message;
        until(async || {
            worker
                .endpoint()
                .inbox_entry(interrupt)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        let event = worker.endpoint().next_dispatch().await.unwrap().unwrap();
        assert_eq!(
            (event.message, event.level),
            (interrupt, WakeLevel::Interrupt)
        );
        until(async || other.endpoint().space_info(space).await.unwrap().cursor >= interrupt.seq)
            .await;
        assert!(other.endpoint().next_dispatch().await.unwrap().is_none());
        let ack = SafetyCommand::AcknowledgeInterrupt { interrupt };
        assert_eq!(
            other
                .endpoint()
                .safety_control(space, ack.clone())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        let terminal = if cannot {
            (
                SafetyCommand::CouldNotInterrupt { interrupt },
                InterruptState::ReportedCouldNot,
            )
        } else {
            (
                SafetyCommand::SafePoint { interrupt },
                InterruptState::SafePointReached,
            )
        };
        for (command, expected) in [(ack, InterruptState::Acknowledged), terminal] {
            let receipt = completed(
                b.call::<ops::SafetyApply>(&SafetyRequest {
                    space,
                    command: Rce::new(&command).unwrap(),
                })
                .await,
            );
            until(async || sdk.space_info(space).await.unwrap().cursor >= receipt.seq).await;
            let reports = completed(
                a.call::<ops::InterruptReports>(&MessageRequest { message: interrupt })
                    .await,
            );
            assert_eq!(reports.len(), 1);
            let report = reports[0].decode().unwrap();
            assert_eq!(report.recipient, target);
            assert_eq!(report.interrupt.state(), expected);
        }
    }
    // A broker reduction still binds after the endpoint's quiet hours end.
    let minute = ((sdk.now().as_millis() / 60_000) % u64::from(rtk_types::QuietHours::DAY)) as u16;
    let hours = rtk_types::QuietHours {
        from_minute: minute,
        until_minute: (minute + 60) % rtk_types::QuietHours::DAY,
        utc_offset_minutes: 0,
        ceiling: WakeLevel::Urgent,
    };
    let recipient = worker.sequencer().await.unwrap();
    worker
        .endpoint()
        .set_and_publish_quiet_hours(&recipient, Some(hours))
        .await
        .unwrap();
    let reduced = completed(
        a.call::<ops::Interrupt>(&InterruptRequest {
            space,
            target,
            interrupt: rtk_proto::InterruptPayload {
                reason: "during quiet hours".into(),
                request: None,
                deadline: sdk.now().saturating_add(DurationMs::from_mins(2)),
            },
        })
        .await,
    );
    assert_eq!(reduced.granted, WakeLevel::Urgent);
    worker.endpoint().set_quiet_hours(None).await.unwrap();
    until(async || {
        worker
            .endpoint()
            .inbox_entry(reduced.message)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let event = worker.endpoint().next_dispatch().await.unwrap().unwrap();
    assert_eq!(
        (event.message, event.level),
        (reduced.message, WakeLevel::Urgent)
    );
    assert_eq!(
        worker
            .endpoint()
            .cooperative_interrupt(reduced.message)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    worker
        .endpoint()
        .finish_activation(running, rtk_sdk::ActivationEnd::Completed)
        .await
        .unwrap();
    drop(recipient);
    drop(client);
    b.close().await;
    a.close().await;
    f.close().await;
}
