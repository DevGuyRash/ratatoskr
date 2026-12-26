//! A holder posts to an existing plain drop box and a member sees it (§13.5).
use crate::support::{self, Daemon, completed};
use rtk_api::{dto::*, ops};
use rtk_links::urls::OpenUrl;
use rtk_net::{Destination, InternalDestination, Network, NetworkPolicy, Protocol};
use rtk_types::{HasOutcome, Outcome};
use std::sync::Arc;

pub fn holder_trusting(ca: Vec<u8>, origin: &str) -> Network {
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
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.into()]),
        None,
        None,
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls)
}

pub async fn creator(daemon: &Daemon, up: &UpResult) -> rtk_identity::DeviceCertificate {
    let devices = completed(
        daemon
            .call::<ops::DeviceList>(&PrincipalPageRequest {
                principal: up.principal,
                cursor: None,
                limit: 64,
            })
            .await,
    );
    devices
        .items
        .into_iter()
        .map(|view| view.certificate.decode().unwrap().statement)
        .find(|certificate| certificate.device == up.device)
        .unwrap()
}

/// A stranger with the URL and `age`: fetch the drop box, open its descriptor against the
/// creator's certificate, seal to the receiver key and post with the bearer. Returns the
/// status of the post, or the refusal that hid the box before there was anything to post.
pub async fn deposit(
    network: &Network,
    certificate: &rtk_identity::DeviceCertificate,
    url: &str,
    link: rtk_types::LinkId,
    content: &[u8],
) -> Result<u16, Outcome> {
    post_to_box(network, certificate, url, link, |descriptor| {
        let key: age::x25519::Recipient = descriptor.receiver.age_recipient.parse().unwrap();
        age::encrypt(&key, content).unwrap()
    })
    .await
}

/// A stranger's post to the box at `url`, sealed as `seal` says from the descriptor that
/// `certificate`'s device signed.
pub async fn post_to_box(
    network: &Network,
    certificate: &rtk_identity::DeviceCertificate,
    url: &str,
    link: rtk_types::LinkId,
    seal: impl FnOnce(&rtk_links::dropbox::OpenedDropBox) -> Vec<u8>,
) -> Result<u16, Outcome> {
    let mut open = OpenUrl::parse(url).unwrap();
    let boxed = rtk_links::client::fetch_box(network, &mut open, false)
        .await
        .map_err(|error| error.outcome())?;
    let descriptor =
        rtk_links::dropbox::open_box(&boxed, &open.fragment, None, certificate, link).unwrap();
    let bearer = descriptor.credential.expose_for_redemption();
    let post = format!(
        "{}/l/{}",
        open.fragment.origin().as_str(),
        data_encoding::BASE32_NOPAD.encode(link.as_bytes())
    );
    let mut request = rtk_net::HttpRequest::new(
        http::Method::POST,
        Destination::parse(&post).unwrap(),
        zeroize::Zeroizing::new(seal(&descriptor)),
    );
    request.headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/age"),
    );
    request.headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {}", bearer.as_str())).unwrap(),
    );
    Ok(network
        .send(
            request,
            rtk_net::Limits {
                absolute: rtk_types::DurationMs::from_secs(65),
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .unwrap()
        .status
        .as_u16())
}

/// Wait for the messages `query` finds in `space`.
pub async fn search(daemon: &Daemon, space: rtk_types::SpaceId, query: &str) -> Vec<MessageView> {
    tokio::time::timeout(support::WAIT, async {
        loop {
            let found = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(space),
                        query: query.into(),
                        page: PageRequest {
                            space: Some(space),
                            cursor: None,
                            limit: 10,
                        },
                    })
                    .await,
            );
            if !found.items.is_empty() {
                break found.items;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no message matches {query:?}"))
}

pub fn plain_box(space: rtk_types::SpaceId) -> LinkCreateRequest {
    LinkCreateRequest {
        passphrase_transfer: None,
        uses: Some(3),
        shortener: None,
        space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_policy::LinkVerb::Post,
        mode: rtk_policy::RetrievalMode::Repeatable,
        messages: vec![],
        expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_hours(2)),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: None,
        enroll: None,
    }
}
