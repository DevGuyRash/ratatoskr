//! Read a link as an independent holder (PRD §13.4, §13.10).
use rtk_links::{linkbox, urls::OpenUrl};
use rtk_net::{Destination, InternalDestination, Network, NetworkPolicy, Protocol};
use rtk_types::{HasOutcome, Outcome};
use std::sync::Arc;

/// A holder's network: only the broker's own pinned certificate is trusted.
pub fn holder(state: &std::path::Path, origin: &str) -> Network {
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

pub async fn open(
    state: &std::path::Path,
    runtime: &rtkd_core::endpoint::EndpointRuntime,
    url: &str,
    redeem: bool,
    pass: Option<&str>,
) -> Result<Vec<u8>, Outcome> {
    let mut open = OpenUrl::parse(url).unwrap();
    let network = holder(state, open.fragment.origin().as_str());
    let boxed = rtk_links::client::fetch_box(&network, &mut open, redeem)
        .await
        .map_err(|error| error.outcome())?;
    let pass = pass.map(|p| rtk_crypto::Passphrase::new(p.to_owned()));
    let unverified =
        linkbox::decrypt(&boxed, &open.fragment, pass.as_ref()).map_err(|error| error.outcome())?;
    let certificate = runtime.endpoint().identity().await.unwrap().certificate;
    let opened = unverified
        .verify(
            &certificate.statement,
            rtk_links::urls::PublicLinkUrl::parse(open.destination().url())
                .unwrap()
                .id(),
        )
        .map_err(|error| error.outcome())?;
    Ok(opened.content.to_vec())
}
