//! Broker integration surfaces, including signed directory search (PRD §13.1, §17.6).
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
    let (origin, certificate, addresses) = endpoint.broker_http_parameters().await?;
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
    let fetcher = rtk_sdk::public_fetch::PublicFetcher::new(
        network,
        context.state_dir.clone(),
        Arc::new(rtk_env::SystemClock),
    )
    .map_err(domain)?;
    let response = match fetcher
        .send(
            rtk_net::HttpRequest::new(
                http::Method::GET,
                destination,
                zeroize::Zeroizing::new(Vec::new()),
            ),
            rtk_net::Limits::default(),
            |notice| {
                if input.direct_fetch_disclosed {
                    Ok(notice.displayed())
                } else {
                    Err(rtk_net::Error::new(
                        rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                    ))
                }
            },
        )
        .await
    {
        Ok(result) => result.response,
        Err(rtk_sdk::SdkError::Net(net))
            if net.kind == rtk_net::ErrorKind::DirectFetchDisclosureRequired =>
        {
            return crate::api::reported(
                operation,
                Outcome::PolicyDenied,
                None,
                Some(rtk_net::fetch::DIRECT_FETCH_DISCLOSURE),
            );
        }
        Err(error) => return Err(domain(error)),
    };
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
    let mut verified = Vec::new();
    let mut unresolved = 0;
    for card in cards.into_iter().filter(|card| {
        input
            .page
            .space
            .is_none_or(|space| card.statement.subject == rtk_proto::CardSubject::Space(space))
    }) {
        match endpoint.endpoint().verify_directory_cards(vec![card]).await {
            Ok(cards) => verified.extend(cards),
            Err(error) if error.outcome() == Outcome::TargetUnavailable => {
                unresolved += 1;
            }
            Err(error) => return Err(domain(error)),
        }
    }
    let items = verified
        .into_iter()
        .map(|card| {
            Ok(rtk_api::dto::CardResult {
                card: rtk_api::dto::Rce::new(&card)
                    .map_err(|_| Error::malformed("directory card"))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let page = super::thread::page(items, &input.page)?;
    if unresolved != 0 {
        // Preserve verified cards and report incomplete resolution to the caller. Until
        // non-member KT lookup is assembled, this also describes an outsider's empty page.
        return serde_json::to_value(rtk_api::dto::Response {
            operation,
            schema: operation.spec().schema_id(),
            reply: rtk_api::dto::Reply::Reported {
                outcome: Outcome::TargetUnavailable,
                result: Some(page),
                proposal_id: None,
                retry_after: None,
                reason: Some(format!("{unresolved} directory cards skipped: authenticated owner/device resolution unavailable")),
            },
        }).map_err(|_| Error::malformed("directory partial response"));
    }
    crate::api::completed(operation, page)
}
