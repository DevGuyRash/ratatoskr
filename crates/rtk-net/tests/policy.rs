use proptest::prelude::*;
use rtk_net::*;
use rtk_types::{HasOutcome, Outcome};

#[test]
fn noncanonical_destinations_and_credentials_are_refused() {
    for url in [
        "http://example.com",
        "https://user:pass@example.com",
        "https://@example.com",
        "https://EXAMPLE.com",
        "https://example.com.",
        "https://2130706433",
        "https://0177.0.0.1",
        "https://0x7f000001",
        "https://127.1",
        "https://127.0.0.01",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:7f00:1]",
        "https://[::ffff:0:7f00:1]",
        "https://[64:ff9b::7f00:1]",
        "https://[2002:7f00:1::]",
        "https://%65xample.com",
        "https://ｅxample.com",
        "https://bücher.example",
        "https://example.com\\@evil.test",
        "https://example.com/#token",
        "https://example.com:0443",
        "https://example.com:0",
        "https://example.com\n",
        "https:///example.com",
        "https://[fe80::1%25eth0]",
        "smtps://example.com/mailbox",
    ] {
        assert!(Destination::parse(url).is_err(), "{url}");
    }
    for url in [
        "https://example.com",
        "https://example.com:443/a?b=c",
        "https://xn--bcher-kva.example/",
        "https://[2606:4700::1111]/",
        "smtps://mail.example:465",
        "imaps://mail.example:993",
        "wss://example.com/socket",
    ] {
        assert!(Destination::parse(url).is_ok(), "{url}");
    }
    let destination = Destination::parse("https://example.com:443/secret?token=abc").unwrap();
    assert_eq!(destination.origin().as_str(), "https://example.com");
    assert!(!format!("{destination:?}").contains("secret"));
}

#[test]
fn all_special_use_ranges_and_mixed_answers_are_denied() {
    for ip in [
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.1",
        "100.100.100.200",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.9",
        "192.0.2.3",
        "192.88.99.1",
        "192.31.196.1",
        "192.52.193.1",
        "192.175.48.1",
        "192.168.2.4",
        "198.18.0.1",
        "198.51.100.5",
        "203.0.113.7",
        "224.0.0.1",
        "255.255.255.255",
        "168.63.129.16",
        "::",
        "::1",
        "::ffff:8.8.8.8",
        "fe80::1",
        "fc00::1",
        "ff02::1",
        "2001:db8::1",
        "2001::1",
        "2002:0808:0808::",
        "3fff::1",
        "2620:4f:8000::1",
    ] {
        let address = ip.parse().unwrap();
        assert!(!is_public_address(address), "{ip}");
        let error = NetworkPolicy::default()
            .validate(
                Destination::parse("https://sink.test/").unwrap(),
                &["8.8.8.8".parse().unwrap(), address],
            )
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::PolicyDenied);
    }
    for ip in [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700::1111",
        "2001:4860:4860::8888",
    ] {
        assert!(is_public_address(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn exceptions_name_the_origin_and_every_internal_ip_and_deny_wins() {
    let target = Destination::parse("https://sink.test:8443/").unwrap();
    let mut policy = NetworkPolicy::default();
    assert_eq!(
        policy
            .validate(target.clone(), &["127.0.0.1".parse().unwrap()])
            .unwrap_err()
            .kind,
        ErrorKind::PortDenied
    );
    policy.allowed_ports.insert((Protocol::Https, 8443));
    policy.internal_destinations.push(InternalDestination {
        origin: target.origin().clone(),
        addresses: ["127.0.0.1".parse().unwrap()].into(),
    });
    let validated = policy
        .validate(target.clone(), &["127.0.0.1".parse().unwrap()])
        .unwrap();
    assert_eq!(validated.internal_exception(), Some(target.origin()));
    assert!(
        policy
            .validate(target.clone(), &["127.0.0.2".parse().unwrap()])
            .is_err()
    );
    assert!(
        policy
            .validate(
                Destination::parse("https://other.test:8443").unwrap(),
                &["127.0.0.1".parse().unwrap()]
            )
            .is_err()
    );
    policy.denied_origins.insert(target.origin().clone());
    assert_eq!(
        policy
            .validate(target, &["127.0.0.1".parse().unwrap()])
            .unwrap_err()
            .kind,
        ErrorKind::OriginDenied
    );
    assert!(
        NetworkPolicy::default()
            .validate(Destination::parse("https://sink.test").unwrap(), &[])
            .is_err()
    );
}

proptest! {
    #[test]
    fn structured_urls_round_trip_and_host_mutations_are_refused(
        scheme in prop::sample::select(vec!["https", "wss", "smtps", "imaps", "smtp", "imap", "ssh", "postgresql"]),
        host in "[a-z][a-z0-9]{0,20}\\.test",
        port in 1u16..=u16::MAX,
        segment in "[a-zA-Z0-9_-]{0,40}",
    ) {
        let path = if matches!(scheme, "https" | "wss") { format!("/{segment}?q={segment}") } else { "/".to_owned() };
        let input = format!("{scheme}://{host}:{port}{path}");
        let parsed = Destination::parse(&input).unwrap();
        let reparsed = Destination::parse(parsed.url()).unwrap();
        prop_assert_eq!(parsed.origin(), reparsed.origin());
        prop_assert_eq!(parsed.port(), port);
        for bad_host in [host.to_uppercase(), format!("{host}."), format!("user@{host}"), "0177.0.0.1".to_owned(), "[::ffff:127.0.0.1]".to_owned()] {
            let mutated = format!("{scheme}://{bad_host}:{port}{path}");
            prop_assert!(Destination::parse(&mutated).is_err());
        }
    }

    #[test]
    fn hostile_url_parser_is_total_and_accepted_origins_are_stable(input in ".{0,9000}") {
        if let Ok(destination) = Destination::parse(&input) {
            let reparsed = Destination::parse(destination.url()).unwrap();
            prop_assert_eq!(destination.origin(), reparsed.origin());
            prop_assert!(!destination.host().ends_with('.'));
        }
    }

}

#[test]
fn sink_limit_also_applies_after_unicode_path_encoding() {
    let input = format!("https://example.com/{}", "🔒".repeat(200));
    assert!(input.chars().count() < 2048);
    assert_eq!(
        Destination::parse(&input)
            .unwrap_err()
            .outcome()
            .to_string(),
        "bound-violated:sink-url-max-length"
    );
}

#[test]
fn mail_port_grants_do_not_authorize_https_or_websocket_sinks() {
    let mut policy = NetworkPolicy::default();
    policy.allowed_ports.insert((Protocol::Smtps, 465));
    for scheme in ["https", "wss"] {
        let target = Destination::parse(&format!("{scheme}://sink.test:465/")).unwrap();
        assert_eq!(
            policy.check_origin(&target).unwrap_err().kind,
            ErrorKind::PortDenied
        );
    }
    let mail = Destination::parse("smtps://sink.test").unwrap();
    assert!(policy.check_origin(&mail).is_ok());
}

#[test]
fn starttls_mail_destinations_require_operator_port_grants() {
    for url in ["smtp://mail.test:587", "imap://mail.test:143"] {
        let destination = Destination::parse(url).unwrap();
        assert_eq!(
            NetworkPolicy::default()
                .check_origin(&destination)
                .unwrap_err()
                .outcome()
                .to_string(),
            "policy-denied"
        );
    }
}

#[test]
fn names_share_a_domain_when_one_owner_could_have_both() {
    let shared = |one: &str, other: &str| {
        let named = |host: &str| Destination::parse(&format!("https://{host}/")).unwrap();
        named(one).shares_domain(&named(other))
    };
    for (one, other) in [
        ("broker.example.org", "broker.example.org"),
        ("broker.example.org", "hooks.example.org"),
        ("example.org", "a.b.example.org"),
        ("chat.firm.co.uk", "hooks.firm.co.uk"),
        ("192.0.2.7", "192.0.2.7"),
        ("localhost", "localhost"),
    ] {
        assert!(shared(one, other), "{one} and {other}");
    }
    for (one, other) in [
        ("broker.example.org", "broker.example.net"),
        ("chat.firm.co.uk", "chat.other.co.uk"),
        // The last two numbers of an address are nobody's domain.
        ("192.0.2.7", "198.51.2.7"),
        ("localhost", "example.org"),
    ] {
        assert!(!shared(one, other), "{one} and {other}");
    }
}
