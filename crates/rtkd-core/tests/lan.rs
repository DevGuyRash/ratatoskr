#![forbid(unsafe_code)]
#![cfg(feature = "lan")]
use rtkd_core::lan::*;
use std::time::{Duration, Instant};
#[test]
fn real_mdns_announces_only_an_opaque_sequencer_and_resolves_it() {
    let mut advertiser = LanDiscovery::announcer()
        .expect("local multicast capability required for LAN feature test");
    let browser = LanDiscovery::new().unwrap();
    let announcement = LanAnnouncement::new(44999, &mut rand_core::OsRng).unwrap();
    let info = announcement.service_info().unwrap();
    assert_eq!(info.get_properties().len(), 1);
    assert_eq!(info.get_property_val_str("protocol"), Some("rtk/1"));
    assert!(info.get_hostname().starts_with("rtk-"));
    assert!(info.get_hostname().ends_with(".local."));
    advertiser.announce(&announcement).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut found = None;
    while Instant::now() < deadline {
        if let Some(service) = browser.next(Duration::from_millis(500)).unwrap()
            && service.fullname == announcement.fullname()
        {
            found = Some(service);
            break;
        }
    }
    browser.shutdown().unwrap();
    advertiser.shutdown().unwrap();
    let service = found.expect("real multicast discovery must resolve the registered service");
    assert_eq!(service.port, 44999);
    assert!(!service.addresses.is_empty());
}

/// Whatever else is announced on the network, a sequencer stays findable for as long as it runs:
/// its announcer takes in no results that nobody reads.
#[test]
fn an_announcer_still_answers_after_many_other_announcements() {
    let mut advertiser = LanDiscovery::announcer().unwrap();
    let announcement = LanAnnouncement::new(44997, &mut rand_core::OsRng).unwrap();
    advertiser.announce(&announcement).unwrap();
    let crowd = mdns_sd::ServiceDaemon::new().unwrap();
    for _ in 0..24 {
        let other = LanAnnouncement::new(44996, &mut rand_core::OsRng).unwrap();
        crowd.register(other.service_info().unwrap()).unwrap();
    }
    std::thread::sleep(Duration::from_secs(5));
    // A peer that starts now has heard no earlier announcement, so only an answer reaches it.
    let browser = LanDiscovery::new().unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut found = false;
    while !found && Instant::now() < deadline {
        found = browser
            .next(Duration::from_millis(500))
            .unwrap()
            .is_some_and(|service| service.fullname == announcement.fullname());
    }
    let _ = browser.shutdown();
    let _ = advertiser.shutdown();
    crowd
        .shutdown()
        .unwrap()
        .recv_timeout(Duration::from_secs(3))
        .unwrap();
    assert!(found, "the sequencer answers a peer that starts later");
}

#[test]
fn shutdown_withdraws_the_announcement_from_a_real_peer() {
    use mdns_sd::ServiceEvent;
    let peer = mdns_sd::ServiceDaemon::new().unwrap();
    let observations = peer.browse("_ratatoskr._tcp.local.").unwrap();
    let mut advertiser = LanDiscovery::announcer().unwrap();
    let announcement = LanAnnouncement::new(44998, &mut rand_core::OsRng).unwrap();
    advertiser.announce(&announcement).unwrap();
    assert!(
        advertiser.announce(&announcement).is_err(),
        "an owner has bounded announcement state"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut resolved = false;
    while Instant::now() < deadline {
        if let Ok(ServiceEvent::ServiceResolved(info)) =
            observations.recv_timeout(Duration::from_millis(500))
            && info.get_fullname() == announcement.fullname()
        {
            resolved = true;
            break;
        }
    }
    advertiser.shutdown().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut removed = false;
    while Instant::now() < deadline {
        if let Ok(ServiceEvent::ServiceRemoved(_, fullname)) =
            observations.recv_timeout(Duration::from_millis(500))
            && fullname == announcement.fullname()
        {
            removed = true;
            break;
        }
    }
    drop(observations);
    peer.shutdown()
        .unwrap()
        .recv_timeout(Duration::from_secs(3))
        .unwrap();
    assert!(resolved, "independent peer must first see the service");
    assert!(removed, "graceful shutdown must send the mDNS goodbye");
}

/// PRD §5.1: what anybody on the network multicasts is untrusted. This truncated host-information
/// record ended the discovery thread of `mdns-sd` 0.13.
#[test]
fn a_truncated_packet_from_the_network_does_not_end_discovery() {
    let browser = LanDiscovery::new().unwrap();
    let mut advertiser = LanDiscovery::announcer().unwrap();
    // An answer with one record: name `a.local`, type HINFO, class IN, no data.
    let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    packet.extend(b"\x01a\x05local\0");
    packet.extend([0, 13, 0, 1, 0, 0, 0, 120, 0, 0]);
    assert_eq!(packet.len(), 31);
    let sender = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    sender.set_multicast_loop_v4(true).unwrap();
    for _ in 0..3 {
        sender.send_to(&packet, "224.0.0.251:5353").unwrap();
    }
    std::thread::sleep(Duration::from_secs(1));
    let announcement = LanAnnouncement::new(44995, &mut rand_core::OsRng).unwrap();
    advertiser.announce(&announcement).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut found = false;
    while !found && Instant::now() < deadline {
        found = browser
            .next(Duration::from_millis(500))
            .unwrap()
            .is_some_and(|service| service.fullname == announcement.fullname());
    }
    let _ = browser.shutdown();
    let _ = advertiser.shutdown();
    assert!(found);
}
