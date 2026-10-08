#![forbid(unsafe_code)]
#![cfg(feature = "lan")]
use rtkd_core::lan::*;
use std::time::{Duration, Instant};
#[test]
fn real_mdns_announces_only_an_opaque_sequencer_and_resolves_it() {
    let advertiser =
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
