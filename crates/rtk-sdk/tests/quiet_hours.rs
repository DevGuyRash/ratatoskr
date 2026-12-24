//! Quiet hours between a device and a real broker (PRD §11.2), when the device's clock is wrong.
mod common;
#[path = "common/world.rs"]
mod world;

use std::sync::Arc;

use common::Member;
use rtk_broker::wire::{AuthorityAck, QuietHoursSubmit};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerQuietHours, QuietHoursReach};
use rtk_types::{DurationMs, QuietHours, WakeLevel};

fn until(hour: u16) -> Option<QuietHours> {
    Some(QuietHours {
        from_minute: 0,
        until_minute: hour * 60,
        utc_offset_minutes: 0,
        ceiling: WakeLevel::None,
    })
}

/// A choice dated by a clock that runs ahead holds on the device alone, and does not outlive the
/// mistake: once the clock is right the broker takes that choice, and every later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrected_clock_gives_the_broker_the_hours_again() {
    let clock = ManualClock::new(SystemClock.now());
    let mut pki = world::broker_pki_at(Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    // Alice's device keeps its own clock; the broker reads the right one.
    pki.clock = Arc::new(SystemClock);
    let world = world::connect_world(pki, alice).await;
    let (endpoint, client) = (&world.alice.endpoint, &world.client);
    let ahead = || clock.set(SystemClock.now().saturating_add(DurationMs::from_hours(1)));
    let shown = async || {
        let view = endpoint.quiet_hours_at(client).await.unwrap();
        (view.hours, view.broker)
    };
    let applied = BrokerQuietHours::Applied;

    ahead();
    for hours in [until(1), until(2)] {
        let set = endpoint.set_and_publish_quiet_hours(client, hours).await;
        assert_eq!(set.unwrap(), QuietHoursReach::ClockAhead);
        assert_eq!(shown().await, (hours, applied(None)));
    }
    clock.set(SystemClock.now());
    let set = endpoint.set_and_publish_quiet_hours(client, until(3)).await;
    assert_eq!(set.unwrap(), QuietHoursReach::Broker);
    assert_eq!(shown().await, (until(3), applied(until(3))));

    // The daemon's upkeep does it as well, for a choice nobody makes again.
    ahead();
    let set = endpoint.set_and_publish_quiet_hours(client, None).await;
    assert_eq!(set.unwrap(), QuietHoursReach::ClockAhead);
    endpoint.publish_quiet_hours(client).await.unwrap();
    assert_eq!(shown().await, (None, applied(until(3))));
    clock.set(SystemClock.now());
    endpoint.publish_quiet_hours(client).await.unwrap();
    assert_eq!(shown().await, (None, applied(None)));

    // Not over a choice that another device made meanwhile, whichever came first.
    ahead();
    let set = endpoint.set_and_publish_quiet_hours(client, until(4)).await;
    assert_eq!(set.unwrap(), QuietHoursReach::ClockAhead);
    let elsewhere = QuietHoursSubmit {
        at: SystemClock.now().saturating_add(DurationMs::from_secs(1)),
        hours: until(5),
        tighten: false,
    };
    let _: AuthorityAck = client.request(&elsewhere, common::WAIT).await.unwrap();
    clock.set(SystemClock.now());
    for _ in 0..2 {
        endpoint.publish_quiet_hours(client).await.unwrap();
        assert_eq!(shown().await, (until(4), applied(until(5))));
    }
    // The next one is dated by the right clock and counts.
    let set = endpoint.set_and_publish_quiet_hours(client, until(6)).await;
    assert_eq!(set.unwrap(), QuietHoursReach::Broker);
    assert_eq!(shown().await, (until(6), applied(until(6))));
    world::shutdown(world).await;
}
