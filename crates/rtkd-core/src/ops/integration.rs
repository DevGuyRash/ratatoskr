//! Broker integration surfaces, including signed directory search (PRD §13.1, §17.6).
use super::*;
use rtk_env::log::{Step, note};

/// Dispatch requests that need broker-owned integration services.
///
/// The endpoint does not own the authority journal, broker directory, bridge store, or gateway
/// process. A request cannot be reported as completed until the corresponding service is present.
pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match request {
        Request::DirectorySearch(request) => {
            super::thread::offset(&request.page)?;
            directory(operation, request, &context).await
        }
        Request::WebhookGet(input) => {
            let entry = super::webhook::get(&context, input.registration).await?;
            crate::api::completed(operation, entry.view)
        }
        Request::WebhookList(input) => {
            let runtime = context.endpoint()?;
            crate::api::completed(
                operation,
                super::webhook::list(&context, &runtime, &input).await?,
            )
        }
        Request::WebhookRemove(input) => crate::api::completed(
            operation,
            super::webhook::remove(&context, input.registration).await?,
        ),
        Request::WebhookRegister(input) => {
            super::webhook::register(operation, &context, input).await
        }
        Request::WebhookVerify(input) => crate::api::completed(
            operation,
            super::webhook::verify(&context, input.registration).await?,
        ),
        Request::WebhookRotate(input) => {
            crate::api::completed(operation, super::webhook::rotate(&context, input).await?)
        }
        Request::WebhookRedrive(input) => {
            crate::api::completed(operation, super::webhook::redrive(&context, input).await?)
        }
        request @ (Request::BridgeAttach(_)
        | Request::BridgeDetach(_)
        | Request::BridgeList(_)
        | Request::BridgeLink(_)
        | Request::BridgeUnlink(_)
        | Request::BridgeProposals(_)
        | Request::BridgeConfirm(_)) => super::bridge::dispatch(operation, request, context).await,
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
    let origin = endpoint.broker_origin().await?;
    let mut url = url::Url::parse(&origin).map_err(|_| Error::malformed("broker origin"))?;
    url.set_path("/v1/directory");
    // The broker answers in batches. A page starts inside the batch its cursor falls into,
    // because the broker's own ranking orders within a batch only.
    const BATCH: usize = rtk_broker::DIRECTORY_BATCH;
    let offset = super::thread::offset(&input.page)?;
    let batch = offset - offset % BATCH;
    url.query_pairs_mut()
        .append_pair("q", &input.query)
        .append_pair("from", &batch.to_string());
    let destination = rtk_net::Destination::parse(url.as_str()).map_err(domain)?;
    let network = endpoint.broker_network().await?;
    let fetcher = rtk_sdk::public_fetch::PublicFetcher::new(
        network,
        context.state_dir.clone(),
        Arc::new(rtk_env::SystemClock),
    )
    .map_err(domain)?
    .held_to(
        endpoint
            .endpoint()
            .security_bounds()
            .await
            .map_err(domain)?,
    );
    let disclosed = input.direct_fetch_disclosed;
    let (body, protection) = match public_read(
        &fetcher,
        http::Method::GET,
        destination,
        Vec::new(),
        disclosed,
    )
    .await?
    {
        Ok(body) => body,
        Err(reason) => {
            return crate::api::reported(operation, Outcome::PolicyDenied, None, Some(reason));
        }
    };
    let cards: Vec<rtk_proto::Signed<rtk_proto::Card>> =
        rtk_codec::from_slice(&body).map_err(|_| Error::malformed("directory cards"))?;
    let batch_end = batch + cards.len();
    let more = cards.len() == BATCH;
    // Only the page asked for is verified: a card of a stranger costs a KT lookup.
    let mut next = offset;
    let mut page = Vec::new();
    for card in cards.into_iter().skip(offset - batch) {
        if page.len() == input.page.limit as usize {
            break;
        }
        next += 1;
        if input
            .page
            .space
            .is_none_or(|space| card.statement.subject == rtk_proto::CardSubject::Space(space))
        {
            page.push(card);
        }
    }
    let next_cursor = (next < batch_end || more).then(|| next.to_string());
    let mut items = Vec::new();
    let mut unresolved = 0;
    for card in page {
        let endpoint = endpoint.endpoint();
        let found = match endpoint.verify_directory_cards(vec![card.clone()]).await {
            Ok(cards) => Ok(cards.into_iter().next()),
            Err(error) if error.outcome() == Outcome::TargetUnavailable => {
                match stranger_lookup(&fetcher, &origin, card.statement.owner, disclosed).await {
                    Ok(Some(proof)) => endpoint.verify_strangers_card(card, proof).await,
                    Ok(None) => Err(error),
                    Err(error) => {
                        note!(
                            Debug,
                            Step::Discovery,
                            "directory owner not resolved",
                            owner = card.statement.owner,
                            outcome = error.outcome()
                        );
                        unresolved += 1;
                        continue;
                    }
                }
            }
            Err(error) => Err(error),
        };
        match found {
            Ok(Some(card)) => {
                let declared = card
                    .availability
                    .filter(|_| matches!(card.subject, rtk_proto::CardSubject::Principal(_)));
                items.push(rtk_api::dto::CardResult {
                    name: card.name.clone(),
                    fetch_protection: protection.as_str().to_owned(),
                    principal: match card.subject {
                        rtk_proto::CardSubject::Principal(id) => Some(id),
                        rtk_proto::CardSubject::Space(_) => None,
                    },
                    declared_disclosure: match (card.subject, card.label, &card.egress) {
                        (rtk_proto::CardSubject::Principal(_), Some(label), Some(egress)) => {
                            Some(rtk_api::dto::CardDisclosure {
                                label,
                                history: card.label_history.clone(),
                                bridges: egress
                                    .bridges
                                    .iter()
                                    .map(|bridge| rtk_api::dto::DeclaredBridge {
                                        platform: bridge.platform.clone(),
                                        mode: bridge.mode,
                                    })
                                    .collect(),
                                webhooks: egress.webhooks,
                                notify_registrations: egress.notify_registrations,
                            })
                        }
                        _ => None,
                    },
                    declared_wake_tier: declared.and_then(|d| d.wake_tier),
                    declared_enforcement: declared.and_then(|d| d.declared_enforcement),
                    declared_reach: declared.and_then(|d| d.declared_reach),
                    card: rtk_api::dto::Rce::new(&card)
                        .map_err(|_| Error::malformed("directory card"))?,
                });
            }
            Ok(None) => {}
            // KT is not there, or not fresh and witnessed: the card is not shown unproven.
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::TargetUnavailable
                        | Outcome::PolicyInputStale
                        | Outcome::VerificationStale
                        | Outcome::SignatureInvalid
                ) =>
            {
                unresolved += 1;
            }
            Err(error) => return Err(domain(error)),
        }
    }
    let page = rtk_api::dto::Page { items, next_cursor };
    if unresolved != 0 {
        // Preserve verified cards and report incomplete resolution to the caller.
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

/// What a public read brought, and how far the way there hides who read it.
type Read = (Vec<u8>, rtk_net::fetch::FetchProtection);

/// One unauthenticated read of the broker's public surface, through the oblivious relay when
/// one is configured (§5); `Err` is the disclosure a direct fetch needs first.
async fn public_read(
    fetcher: &rtk_sdk::public_fetch::PublicFetcher,
    method: http::Method,
    destination: rtk_net::Destination,
    body: Vec<u8>,
    disclosed: bool,
) -> Result<std::result::Result<Read, &'static str>> {
    let limits = rtk_net::Limits::default();
    let request = rtk_net::HttpRequest::new(method, destination, zeroize::Zeroizing::new(body));
    let mut told = rtk_net::fetch::DIRECT_FETCH_DISCLOSURE;
    let result = match fetcher
        .send(request, limits, |notice| {
            told = notice.text();
            if disclosed {
                Ok(notice.displayed())
            } else {
                Err(rtk_net::Error::new(
                    rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                ))
            }
        })
        .await
    {
        Ok(result) => result,
        Err(rtk_sdk::SdkError::Net(net))
            if net.kind == rtk_net::ErrorKind::DirectFetchDisclosureRequired =>
        {
            return Ok(Err(told));
        }
        Err(error) => return Err(domain(error)),
    };
    let response = result.response;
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
    Ok(Ok((response.body.to_vec(), result.protection)))
}

/// The KT entry of a card's owner this endpoint never met, read the way the card was.
async fn stranger_lookup(
    fetcher: &rtk_sdk::public_fetch::PublicFetcher,
    origin: &str,
    owner: rtk_types::PrincipalId,
    disclosed: bool,
) -> Result<Option<rtk_sdk::KtProof>> {
    let at = |path: &str| rtk_net::Destination::parse(&format!("{origin}{path}")).map_err(domain);
    let read = async |method, path, body| {
        public_read(fetcher, method, at(path)?, body, disclosed)
            .await?
            .map(|(body, _)| body)
            .map_err(|_| Error::refused(Outcome::PolicyDenied, "directory owner lookup"))
    };
    let request = rtk_sdk::kt_lookup_request(owner).map_err(domain)?;
    let lookup = read(http::Method::POST, rtk_sdk::KT_LOOKUP_PATH, request).await?;
    let checkpoint = read(http::Method::GET, rtk_sdk::KT_CHECKPOINT_PATH, Vec::new()).await?;
    rtk_sdk::kt_lookup_proof(&lookup, checkpoint).map_err(domain)
}
