//! Links and pastes through the shipped binaries (PRD §13.4, §13.5, §13.10): `rtk` talks to
//! `rtkd`, whose embedded broker serves the box, and a holder opens it with only the URL.
#![cfg(unix)]
mod support;

use rtk_api::{dto::*, ops};
use rtk_links::{linkbox, urls::OpenUrl};
use rtk_net::{Destination, InternalDestination, Network, NetworkPolicy, Protocol};
use rtk_types::Outcome;
use std::sync::Arc;
use support::{Daemon, completed};

/// A holder's network: only the broker's own pinned certificate is trusted.
fn holder(state: &std::path::Path, origin: &str) -> Network {
    let destination = Destination::parse(origin).unwrap();
    let mut policy = NetworkPolicy::default();
    policy.allowed_origins.insert(destination.origin().clone());
    policy
        .allowed_ports
        .insert((Protocol::Https, destination.port()));
    policy.internal_destinations.push(InternalDestination {
        origin: destination.origin().clone(),
        addresses: [std::net::Ipv4Addr::LOCALHOST.into()].into(),
    });
    let ca = std::fs::read(state.join("broker/tls.der")).unwrap();
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.into()]),
        None,
        None,
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls)
}

/// What a holder gets from `url`: the decrypted bytes whose provenance names a device the
/// creating principal really has, or the outcome of the refusal.
async fn open(
    daemon: &Daemon,
    url: &str,
    redeem: bool,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, Outcome> {
    use rtk_types::HasOutcome;
    let mut open = OpenUrl::parse(url).unwrap();
    let network = holder(daemon.state.path(), open.fragment.origin().as_str());
    let boxed = rtk_links::client::fetch_box(&network, &mut open, redeem)
        .await
        .map_err(|error| error.outcome())?;
    let passphrase = passphrase.map(|text| rtk_crypto::Passphrase::new(text.to_owned()));
    let unverified = linkbox::decrypt(&boxed, &open.fragment, passphrase.as_ref())
        .map_err(|error| error.outcome())?;
    let (principal, device) = unverified.creator_hint();
    let devices = completed(
        daemon
            .call::<ops::DeviceList>(&PrincipalPageRequest {
                principal,
                cursor: None,
                limit: 64,
            })
            .await,
    );
    let certificate = devices
        .items
        .into_iter()
        .map(|view| view.certificate.decode().unwrap().statement)
        .find(|certificate| certificate.device == device)
        .expect("the creating device is one of the creator's devices");
    let link = rtk_links::urls::PublicLinkUrl::parse(open.destination().url())
        .unwrap()
        .id();
    let opened = unverified
        .verify(&certificate, link)
        .map_err(|error| error.outcome())?;
    Ok(opened.content.to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_paste_prints_a_url_that_opens_once_and_a_passphrase_makes_it_l2() {
    let daemon = Daemon::start().await;
    let (status, _) = daemon.cli(&["up"], None).await;
    assert!(status.success(), "rtk up must complete");

    // `rtk paste --once < file`: the URL carries the key only in its fragment.
    let content = b"burn after reading \xff\x00 bytes";
    let (status, pasted) = daemon
        .cli(&["paste", "--once", "--expire", "1h"], Some(content))
        .await;
    assert!(status.success(), "{pasted}");
    let url = pasted["reply"]["result"]["share_url"].as_str().unwrap();
    assert!(url.contains('#'), "the key travels in the fragment");
    assert_eq!(pasted["reply"]["result"]["mode"], "once");
    assert_eq!(pasted["reply"]["result"]["level"], "L1");
    assert!(
        pasted["reply"]["result"]
            .get("credential_transfer")
            .is_none(),
        "the private handoff is consumed by the client"
    );
    assert!(
        pasted["reply"]["result"]["public_url"]
            .as_str()
            .unwrap()
            .find('#')
            .is_none()
    );
    // A GET shows instructions and consumes nothing; the one POST returns the pasted bytes.
    assert!(open(&daemon, url, false, None).await.is_err());
    assert_eq!(open(&daemon, url, true, None).await.unwrap(), content);
    assert_eq!(
        open(&daemon, url, true, None).await.unwrap_err(),
        Outcome::NotFound,
        "the box is deleted after the first confirmed redemption"
    );

    // `--passphrase` makes it L2: a generated passphrase is shown beside the URL, never in it.
    let (status, secured) = daemon
        .cli(&["paste", "--passphrase"], Some(b"second paste"))
        .await;
    assert!(status.success(), "{secured}");
    assert_eq!(secured["reply"]["result"]["level"], "L2");
    let url = secured["reply"]["result"]["share_url"].as_str().unwrap();
    let passphrase = secured["reply"]["result"]["passphrase"].as_str().unwrap();
    assert!(!url.contains(passphrase));
    assert!(open(&daemon, url, false, None).await.is_err());
    assert_eq!(
        open(&daemon, url, false, Some(passphrase)).await.unwrap(),
        b"second paste"
    );
    // The creator lists, reads and revokes it; after revocation the holder gets not-found.
    let (status, listed) = daemon
        .cli(
            &[
                "link",
                "list",
                "--args",
                r#"{"space":null,"cursor":null,"limit":10}"#,
            ],
            None,
        )
        .await;
    assert!(status.success(), "{listed}");
    let items = listed["reply"]["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let link = secured["reply"]["result"]["link"].as_str().unwrap();
    let args = format!(r#"{{"link":"{link}"}}"#);
    let (status, _) = daemon.cli(&["link", "revoke", "--args", &args], None).await;
    assert!(status.success());
    assert_eq!(
        open(&daemon, url, false, Some(passphrase))
            .await
            .unwrap_err(),
        Outcome::NotFound
    );
    // An empty paste is refused before anything is staged.
    let (status, empty) = daemon.cli(&["paste"], Some(b"")).await;
    assert!(!status.success(), "{empty}");
}
