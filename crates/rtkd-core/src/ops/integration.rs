use super::*;

/// Dispatch requests that need broker-owned integration services.
///
/// The endpoint does not own the authority journal, broker directory, bridge store, or gateway
/// process. A request cannot be reported as completed until the corresponding service is present.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("integration operation mismatch"));
    }

    match request {
        request @ (Request::NotifyAdd(_) | Request::NotifyRemove(_) | Request::NotifyList(_)) => {
            super::notify::dispatch(operation, request, context).await
        }
        Request::DirectorySearch(request) => {
            if operation != OperationId::DirectorySearch {
                return Err(Error::malformed("integration operation mismatch"));
            }
            super::thread::offset(&request.page)?;
            directory(operation, request, &context).await
        }
        Request::WebhookRegister(_)
        | Request::WebhookGet(_)
        | Request::WebhookList(_)
        | Request::WebhookRemove(_)
        | Request::WebhookVerify(_)
        | Request::WebhookRotate(_)
        | Request::WebhookRedrive(_)
        | Request::BridgeAttach(_)
        | Request::BridgeDetach(_)
        | Request::BridgeList(_)
        | Request::BridgeLink(_)
        | Request::BridgeConfirm(_) => {
            let (outcome, reason) = match operation {
                OperationId::WebhookRegister
                | OperationId::WebhookGet
                | OperationId::WebhookList
                | OperationId::WebhookRemove
                | OperationId::WebhookVerify
                | OperationId::WebhookRotate
                | OperationId::WebhookRedrive => (
                    Outcome::TargetUnavailable,
                    "webhook registration service assembly",
                ),
                OperationId::BridgeAttach
                | OperationId::BridgeDetach
                | OperationId::BridgeList
                | OperationId::BridgeLink
                | OperationId::BridgeConfirm => {
                    if !super::notify::bridge_milestone_present() {
                        (
                            // PRD §25 E3: no ingest/mirror milestone is assembled in this daemon
                            // build. A library's platform tests alone do not ship that milestone.
                            Outcome::CapabilityAbsent,
                            "bridge milestone not present in this build",
                        )
                    } else {
                        (
                            Outcome::TargetUnavailable,
                            "bridge runtime is not configured",
                        )
                    }
                }
                _ => return Err(Error::malformed("integration operation mismatch")),
            };
            crate::api::reported(operation, outcome, None, Some(reason))
        }
        _ => Err(Error::malformed("integration operation mismatch")),
    }
}

async fn directory(
    operation: OperationId,
    input: rtk_api::dto::DirectorySearchRequest,
    context: &DispatchContext,
) -> Result<Value> {
    if input.query.len() > 256 {
        return Err(Error::malformed("directory query"));
    }
    let endpoint = context.endpoint()?;
    endpoint.sequencer().await?;
    let (origin, certificate, addresses) = if let Some(origin) =
        endpoint.embedded_broker_origin().await?
    {
        (
            origin,
            tokio::fs::read(context.state_dir.join("broker/tls.der")).await?,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
    } else {
        let bytes = tokio::fs::read(context.state_dir.join("remote-broker.rce")).await?;
        let provision: crate::endpoint::RemoteBrokerProvision = rtk_codec::from_slice(&bytes)
            .map_err(|_| Error::malformed("remote broker provision"))?;
        let mut url = url::Url::parse(&provision.endpoint)
            .map_err(|_| Error::malformed("remote broker endpoint"))?;
        url.set_scheme("https")
            .map_err(|_| Error::malformed("broker HTTPS origin"))?;
        (
            url.origin().ascii_serialization(),
            provision.ca,
            provision.addresses,
        )
    };
    let mut url = url::Url::parse(&origin).map_err(|_| Error::malformed("broker origin"))?;
    url.set_path("/v1/directory");
    url.query_pairs_mut().append_pair("q", &input.query);
    let destination = rtk_net::Destination::parse(url.as_str()).map_err(domain)?;
    let mut policy = rtk_net::NetworkPolicy::default();
    policy.allowed_ports.clear();
    policy
        .allowed_ports
        .insert((rtk_net::Protocol::Https, destination.port()));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: destination.origin().clone(),
            addresses: addresses.into_iter().collect(),
        });
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![certificate.into()]),
        None,
        None,
        Arc::new(rtk_env::SystemClock),
    )
    .map_err(domain)?;
    let network = rtk_net::Network::new(
        policy,
        Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
        tls,
    );
    let response = network
        .send(
            rtk_net::HttpRequest::new(
                http::Method::GET,
                destination,
                zeroize::Zeroizing::new(Vec::new()),
            ),
            rtk_net::Limits::default(),
            rtk_net::SendProgress::default(),
        )
        .await
        .map_err(domain)?;
    if response.status == http::StatusCode::TOO_MANY_REQUESTS {
        return Err(Error::refused(Outcome::Overloaded, "directory rate limit"));
    }
    if !response.status.is_success() {
        return Err(Error::refused(
            if response.status == http::StatusCode::NOT_FOUND {
                Outcome::NotFound
            } else {
                Outcome::TargetUnavailable
            },
            "directory broker response",
        ));
    }
    let cards: Vec<rtk_proto::Signed<rtk_proto::Card>> =
        rtk_codec::from_slice(&response.body).map_err(|_| Error::malformed("directory cards"))?;
    let cards = endpoint
        .endpoint()
        .verify_directory_cards(cards)
        .await
        .map_err(|error| {
            Error::refused(
                error.outcome(),
                "directory owner/device authority cannot be verified",
            )
        })?;
    let items = cards
        .into_iter()
        .filter(|card| {
            input
                .page
                .space
                .is_none_or(|space| card.subject == rtk_proto::CardSubject::Space(space))
        })
        .map(|card| {
            Ok(rtk_api::dto::CardResult {
                card: rtk_api::dto::Rce::new(&card)
                    .map_err(|_| Error::malformed("directory card"))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    crate::api::completed(operation, super::thread::page(items, &input.page)?)
}
