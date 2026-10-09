use rtk_net::{Destination, Dns, ErrorKind};
use rtk_testkit::FakeDns;
use std::{net::IpAddr, sync::atomic::Ordering};

#[tokio::test]
async fn dns_rebinds_keeps_mixed_records_and_repeats_its_last_answer() {
    let public: IpAddr = "93.184.216.34".parse().unwrap();
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    let private: IpAddr = "10.0.0.1".parse().unwrap();
    let dns = FakeDns::new(vec![vec![public], vec![metadata, private, public]]);
    assert_eq!(dns.resolve("destination.test").await.unwrap(), [public]);
    for _ in 0..2 {
        assert_eq!(
            dns.resolve("destination.test").await.unwrap(),
            [metadata, private, public]
        );
    }
    assert_eq!(dns.calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        FakeDns::loopback().resolve("local.test").await.unwrap(),
        [IpAddr::from([127, 0, 0, 1])]
    );
    assert!(
        matches!(FakeDns::new(vec![]).resolve("missing.test").await, Err(error) if error.kind == ErrorKind::Dns)
    );
    // Decimal notation is a URL-parser scenario, not a DNS record type.
    assert!(Destination::parse("https://2852039166/").is_err());
}
