#![forbid(unsafe_code)]
#![cfg(feature = "lan")]
use rtkd_core::lan::*;
use std::time::{Duration, Instant};
#[test]
fn real_mdns_announces_only_an_opaque_sequencer_and_resolves_it() {
    let mut advertiser =
        LanDiscovery::new().expect("local multicast capability required for LAN feature test");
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
    assert!(!service.authenticated(), "mDNS does not replace mutual TLS");
}

#[test]
fn shutdown_withdraws_the_announcement_from_a_real_peer() {
    use mdns_sd::ServiceEvent;
    let peer = mdns_sd::ServiceDaemon::new().unwrap();
    let observations = peer.browse("_ratatoskr._tcp.local.").unwrap();
    let mut advertiser = LanDiscovery::new().unwrap();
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
