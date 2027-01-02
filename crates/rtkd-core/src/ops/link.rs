use super::*;
use rtk_env::log::{Step, note};

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::Locate, Request::Locate(input)) => {
            let locator = endpoint
                .endpoint()
                .create_locator_artifact(input.target)
                .await
                .map_err(domain)?;
            let url = if input.web {
                let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
                let origin = match endpoint.installed_remote(&config).await? {
                    Some(origin) => Some(origin),
                    None => endpoint.embedded_broker_origin().await?,
                };
                origin
                    .as_deref()
                    .map(|origin| {
                        let destination = rtk_net::Destination::parse(origin).map_err(domain)?;
                        let origin = destination.origin().as_str();
                        let web_origin = origin
                            .strip_prefix("wss://")
                            .map_or_else(|| origin.to_owned(), |host| format!("https://{host}"));
                        let web_origin = url::Url::parse(&web_origin)
                            .map_err(|_| Error::malformed("locator broker origin"))?
                            .origin()
                            .ascii_serialization();
                        rtk_sdk::web_locator(&rtk_sdk::native_locator(&locator), &web_origin)
                            .map_err(domain)
                    })
                    .transpose()?
            } else {
                None
            };
            crate::api::completed(
                operation,
                rtk_api::dto::LocateResult {
                    locator: rtk_api::dto::Rce::new(&locator)
                        .map_err(|_| Error::malformed("locator"))?,
                    url,
                },
            )
        }
        (OperationId::LocatorRotate, Request::LocatorRotate(input)) => {
            super::message::queued(
                operation,
                endpoint.endpoint().rotate_locator_key(input.space).await,
                &context,
            )
            .await
        }
        (OperationId::LocatorResolve, Request::LocatorResolve(input)) => {
            let locator = input
                .locator
                .decode()
                .map_err(|_| Error::malformed("locator"))?;
            let resolution = endpoint
                .endpoint()
                .resolve_locator_artifact(locator)
                .await
                .map_err(domain)?;
            use rtk_api::dto::LocatorView;
            use rtk_sdk::LocatorResolution;
            // The encrypted locator names no plaintext space for the router to check.
            if let Some(caller) = context.caller.and_then(|caller| caller.frontend) {
                let space = match &resolution {
                    LocatorResolution::Resolved(message)
                    | LocatorResolution::Superseded {
                        latest: message, ..
                    } => message.space,
                    LocatorResolution::Thread { space, .. } | LocatorResolution::Space(space) => {
                        *space
                    }
                };
                caller.require_space(
                    endpoint
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?
                        .label,
                )?;
            }
            let (message, edited) = match resolution {
                LocatorResolution::Resolved(message) => (message, None),
                LocatorResolution::Superseded { original, latest } => (latest, Some(original)),
                LocatorResolution::Thread { space, thread } => {
                    let thread = super::thread::view(endpoint.endpoint(), space, thread)
                        .await?
                        .ok_or_else(|| Error::refused(Outcome::NotVisible, "located thread"))?;
                    return crate::api::completed(operation, LocatorView::Thread { thread });
                }
                LocatorResolution::Space(space) => {
                    let info = endpoint
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?;
                    return crate::api::completed(
                        operation,
                        LocatorView::Space {
                            space: Box::new(space_view(&info)),
                        },
                    );
                }
            };
            let message = match super::message::read(&endpoint, message).await {
                Err(error) if error.outcome() == Outcome::NotFound => {
                    // What was said before this member joined is in its archive.
                    let sdk = endpoint.endpoint();
                    let held = sdk.archived_message(message).await.map_err(domain)?;
                    super::message::archived(sdk, vec![held])
                        .await?
                        .pop()
                        .ok_or(error)?
                }
                message => message?,
            };
            crate::api::completed(
                operation,
                LocatorView::Message {
                    message: Box::new(message),
                    edited,
                },
            )
        }
        (OperationId::LinkCreate, Request::LinkCreate(input)) => {
            create(operation, input, &endpoint, &context)
                .await
                .map_err(|error| creation_error(operation, error))
        }
        (OperationId::LinkGet, Request::LinkGet(input)) => {
            let space = link_scope(&endpoint, &context, input.link).await?;
            let client = endpoint.sequencer_for(space).await?;
            let summary = client
                .link_get(space, input.link, broker_origin(&endpoint, &context).await?)
                .await
                .map_err(domain)?;
            let mut view = link_view(summary, None);
            add_local_details(&endpoint, space, &mut view).await?;
            crate::api::completed(operation, view)
        }
        (OperationId::LinkList, Request::LinkList(input)) => {
            let mut spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.endpoint().spaces().await.map_err(domain)?,
            };
            spaces.sort();
            let cursor: Option<(rtk_types::SpaceId, rtk_types::LinkId)> = input
                .cursor
                .as_deref()
                .map(|cursor| {
                    let (space, link) = cursor
                        .split_once('/')
                        .ok_or_else(|| Error::malformed("link cursor"))?;
                    Ok::<_, Error>((
                        space.parse().map_err(|_| Error::malformed("link cursor"))?,
                        link.parse().map_err(|_| Error::malformed("link cursor"))?,
                    ))
                })
                .transpose()?;
            if cursor.is_some_and(|(space, _)| !spaces.contains(&space)) {
                return Err(Error::malformed("link cursor scope"));
            }
            let origin = broker_origin(&endpoint, &context).await?;
            let mut items = Vec::new();
            let mut next_cursor = None;
            for space in spaces {
                if cursor.is_some_and(|(after, _)| space < after) {
                    continue;
                }
                let after = cursor
                    .filter(|(after, _)| *after == space)
                    .map(|(_, link)| link);
                let remaining = (input.limit as usize).saturating_sub(items.len());
                if remaining == 0 {
                    break;
                }
                let limit = u16::try_from(remaining.min(256))
                    .map_err(|_| Error::malformed("link limit"))?;
                let client = endpoint.sequencer_for(space).await?;
                let rows = match client.link_list(space, after, limit, origin.clone()).await {
                    Ok(rows) => rows,
                    // A space the broker does not know (a local-only one) has no links.
                    Err(error) if error.outcome() == Outcome::NotFound => continue,
                    Err(error) => return Err(domain(error)),
                };
                for row in rows {
                    next_cursor = Some(format!("{}/{}", space, row.declaration.link));
                    let mut view = link_view(row, None);
                    add_local_details(&endpoint, space, &mut view).await?;
                    items.push(view);
                }
                if items.len() == input.limit as usize {
                    break;
                }
            }
            if items.len() < input.limit as usize {
                next_cursor = None;
            }
            crate::api::completed(operation, rtk_api::dto::Page { items, next_cursor })
        }
        (OperationId::LinkRevoke, Request::LinkRevoke(input)) => {
            let space = link_scope(&endpoint, &context, input.link).await?;
            let client = endpoint.sequencer_for(space).await?;
            // Whom to remove is settled first, so that nobody who may not remove them ends the
            // link believing that its guests go too.
            if input.remove_guests {
                endpoint
                    .endpoint()
                    .remove_link_guests(space, input.link)
                    .await
                    .map_err(domain)?;
            }
            let committed = client
                .revoke_link(space, input.link)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: committed.generation,
                    seq: rtk_types::Seq(committed.position),
                },
            )
        }
        (OperationId::Paste, Request::Paste(input)) => paste(operation, input, &endpoint, &context)
            .await
            .map_err(|error| creation_error(operation, error)),
        (OperationId::LinkOpen, Request::LinkOpen(input))
        | (OperationId::LinkRedeem, Request::LinkRedeem(input)) => {
            open(operation, input, &endpoint, &context).await
        }
        (OperationId::LinkPost, Request::LinkPost(input)) => {
            post(operation, input, &endpoint, &context).await
        }
        _ => unavailable(operation, "link operation mismatch"),
    }
}

pub(crate) const PASTE_TIMEOUT: &str =
    "The note may already be queued. Repeat the paste with the same input to resume it.";

/// A queued note, request or declaration does not establish link creation.
fn creation_error(operation: OperationId, error: Error) -> Error {
    match error.outcome() {
        Outcome::DurablyQueued | Outcome::TimedOut if operation == OperationId::Paste => {
            Error::refused(Outcome::TimedOut, PASTE_TIMEOUT)
        }
        Outcome::DurablyQueued => domain(Outcome::TimedOut),
        outcome if !operation.spec().allows(&outcome) => {
            note!(
                Warn,
                Step::Message,
                "link creation did not settle; its outcome is reported as unknown",
                outcome
            );
            domain(Outcome::OutcomeUnknown { reason: None })
        }
        _ => error,
    }
}

/// The HTTPS origin of the attached sequencer, which serves the link pages.
async fn broker_origin(endpoint: &EndpointRuntime, context: &DispatchContext) -> Result<String> {
    let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
    let origin = match endpoint.installed_remote(&config).await? {
        Some(origin) => origin,
        None => endpoint
            .embedded_broker_origin()
            .await?
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "broker HTTPS origin"))?,
    };
    let origin = origin
        .strip_prefix("wss://")
        .map_or_else(|| origin.clone(), |host| format!("https://{host}"));
    let destination = rtk_net::Destination::parse(&origin).map_err(domain)?;
    Ok(destination.origin().as_str().into())
}

/// A host-trusting surface may not reach a host-confidential space (§3.4 path 3b).
fn frontend(context: &DispatchContext, label: rtk_types::ConfidentialityLabel) -> Result<()> {
    if let Some(frontend) = context.caller.and_then(|caller| caller.frontend) {
        frontend.require_space(label)?;
    }
    Ok(())
}

/// The space of a link this endpoint created.
async fn link_scope(
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
    link: rtk_types::LinkId,
) -> Result<rtk_types::SpaceId> {
    let space = endpoint
        .endpoint()
        .link_scope(link)
        .await
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "link"))?;
    if let Some(caller) = context.caller.and_then(|caller| caller.frontend) {
        caller.require_space(
            endpoint
                .endpoint()
                .space_info(space)
                .await
                .map_err(domain)?
                .label,
        )?;
    }
    Ok(space)
}

fn link_view(
    summary: rtk_sdk::links::LinkSummary,
    transfer: Option<(rtk_api::dto::TransferId, u32)>,
) -> rtk_api::dto::LinkView {
    let d = summary.declaration;
    rtk_api::dto::LinkView {
        drop_offer: None,
        sharing_notice: d.sharing_notice(),
        skipped: d.skipped.len(),
        credential_transfer: transfer.map(|(id, _)| id),
        credential_size: transfer.map(|(_, size)| size),
        link: d.link,
        level: d.level,
        verb: d.verb,
        mode: d.mode,
        public_url: summary.public_url,
        expiry: d.expiry,
        credential_proposal: None,
        revoked: matches!(
            summary.state,
            rtk_links::machine::State::Revoked | rtk_links::machine::State::ServingRevoked
        ),
        short_url: None,
        shortened_without_url: false,
        shortener_outcome: None,
        short_url_cleanup: None,
        uses: d.uses,
        redemptions: summary.redemptions,
        join: (d.verb == rtk_policy::LinkVerb::JoinGuest).then(|| rtk_api::dto::LinkJoinView {
            threads: d.guest_threads.into_iter().collect(),
            approve_on_redeem: d.approve_on_redeem,
            projection: matches!(
                d.join_target,
                Some(rtk_links::machine::JoinTarget::Projection { .. })
            ),
            redeemers: Vec::new(),
            guests: Vec::new(),
        }),
        enrolling: None,
        enroll_problem: None,
        leaked: false,
    }
}

/// Cleanup on the creating endpoint, who waits for a decision and who came in by this link
/// (§13.8).
async fn add_local_details(
    endpoint: &EndpointRuntime,
    space: rtk_types::SpaceId,
    view: &mut rtk_api::dto::LinkView,
) -> Result<()> {
    let endpoint = endpoint.endpoint();
    let (short, missing) = endpoint.link_shortening(view.link).await.map_err(domain)?;
    view.short_url = short.map(|url| url.as_str().to_owned());
    view.shortened_without_url = missing;
    if let Some((url, status)) = endpoint.short_cleanup(view.link).await.map_err(domain)? {
        use rtk_sdk::links::ShortCleanup;
        view.short_url = Some(url.as_str().to_owned());
        let reason = match status {
            ShortCleanup::Pending => {
                "Cleanup is pending. The daemon will try automatically.".to_owned()
            }
            ShortCleanup::Retry(outcome) => {
                let reason = format!("The daemon will retry after {outcome}.");
                view.shortener_outcome = Some(outcome);
                reason
            }
            ShortCleanup::KeyWithdrawn => {
                "The key was withdrawn. Automatic cleanup has stopped.".to_owned()
            }
            ShortCleanup::KeyExpired => {
                "The key expired. Automatic cleanup has stopped.".to_owned()
            }
        };
        view.short_url_cleanup = Some(format!(
            "Short URL removal is unconfirmed. {reason} Check the mapping in Shlink and remove it only if it still points to this link, or ask the operator."
        ));
    }
    view.leaked = endpoint.link_leaked(view.link).await.map_err(domain)?;
    if let Some(join) = &mut view.join {
        let waiting = endpoint.link_redeemers(view.link).await.map_err(domain)?;
        join.redeemers = waiting.into_iter().map(redeemer_view).collect();
        join.guests = endpoint
            .link_guests(space, view.link)
            .await
            .map_err(domain)?;
    }
    if view.verb == rtk_policy::LinkVerb::Enroll {
        view.enrolling = endpoint
            .enrollment_link_redeemer(view.link)
            .await
            .map_err(domain)?
            .map(redeemer_view);
        view.enroll_problem = endpoint
            .enrollment_link_problem(view.link)
            .await
            .map_err(domain)?;
    }
    Ok(())
}

pub(super) fn party_view(party: rtk_sdk::LinkParty) -> rtk_api::dto::LinkPartyView {
    rtk_api::dto::LinkPartyView {
        principal: party.principal,
        handle: party.handle,
        who: party.who.to_string(),
        org: party.org,
        kind: super::governance::requester_kind(party.kind),
    }
}

fn redeemer_view(waiting: rtk_sdk::LinkRedemption) -> rtk_api::dto::LinkRedeemerView {
    rtk_api::dto::LinkRedeemerView {
        request: waiting.request,
        principal: waiting.principal,
        device: waiting.device,
        code: waiting.code,
        proposal: waiting.proposal,
        who: waiting.party.map(party_view),
    }
}

/// What redeeming a link takes: its URL, its passphrase, and the network that reaches it.
pub(crate) type Redeemable = (
    zeroize::Zeroizing<String>,
    Option<zeroize::Zeroizing<Vec<u8>>>,
    rtk_net::Network,
);
pub(crate) async fn redeemable(
    input: &rtk_api::dto::JoinLinkInput,
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<Redeemable> {
    let transfer = Some(input.credential_transfer);
    let url = holder_url(endpoint, context, input.link, transfer, false).await?;
    let passphrase = passphrase_of(context, input.passphrase_transfer).await?;
    let network = network_for(endpoint, &url).await?;
    Ok((url, passphrase, network))
}

async fn admission_network(
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
    destination: &rtk_net::Destination,
    agreed: bool,
    network: rtk_net::Network,
) -> Result<(rtk_net::Network, bool)> {
    let origin = destination.origin().as_str();
    let partner = origin != broker_origin(endpoint, context).await?;
    let network = if !partner {
        network
    } else {
        let broker = endpoint
            .endpoint()
            .partner_broker_at(origin.to_owned())
            .await
            .map_err(domain)?
            .ok_or_else(|| {
                Error::refused(
                    Outcome::TargetMismatch,
                    "a join link needs this organization's broker or an installed partner",
                )
            })?;
        if !agreed {
            return Err(Error::refused(Outcome::PolicyDenied, rtk_sdk::GUEST_ROUTE));
        }
        crate::endpoint::pinned_network(destination, broker.ca, broker.addresses, None)?
    };
    Ok((network, partner))
}

/// A fragment-free handle grants discovery only. Never treat its metadata as a
/// verified invitation or submit a note to a key taken straight from a web page.
pub(super) async fn handle(
    input: &rtk_api::dto::JoinLinkInput,
    agreed: bool,
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<Option<rtk_links::client::AdmissionHandle>> {
    let bytes = super::transfer::read_completed(context, input.credential_transfer, 4096).await?;
    if bytes.contains(&b'#') || bytes.starts_with(b"rtk-link-credential/1") {
        return Ok(None);
    }
    let url = rtk_links::urls::PublicLinkUrl::parse(
        std::str::from_utf8(&bytes)
            .map_err(|_| Error::malformed("handle URL"))?
            .trim(),
    )
    .map_err(domain)?;
    if url.id() != input.link || input.passphrase_transfer.is_some() {
        return Err(Error::refused(Outcome::TargetMismatch, "admission handle"));
    }
    let network = endpoint.link_network(url.origin().as_str()).await?;
    let (network, _) = admission_network(
        endpoint,
        context,
        &url.destination().map_err(domain)?,
        agreed,
        network,
    )
    .await?;
    rtk_links::client::fetch_handle(&network, &url)
        .await
        .map(Some)
        .map_err(domain)
}

/// A link this endpoint redeemed.
pub(super) struct Joined {
    pub progress: rtk_sdk::JoinProgress,
    pub redemption: rtk_sdk::LinkRedemption,
    /// The server of another organization issued it.
    partner: bool,
}

impl Joined {
    pub fn next_step(&self) -> Option<String> {
        let state = super::governance::exchange_view(self.progress.clone()).state;
        let step = rtk_api::dto::JoinView::next_step(&state);
        if !self.partner {
            return step;
        }
        let told = format!("{} {}", rtk_sdk::GUEST_ROUTE, step.unwrap_or_default());
        Some(told.trim_end().to_owned())
    }
}

/// `join` with a link (§13.5, §13.8): fetch and open its ticket box, then redeem it. The join
/// driver carries the redemption to the broker and the exchange to its end. What a partner's link
/// tells the two servers is `agreed` to before anything is sent (§18.7).
pub(super) async fn join(
    input: rtk_api::dto::JoinLinkInput,
    agreed: bool,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Joined> {
    let (url, passphrase, network) = redeemable(&input, endpoint, context).await?;
    // Fetch only the public box at the exact pinned origin. The SDK checks
    // the creator and sends the redemption over the authenticated peer link.
    let parsed = rtk_links::urls::OpenUrl::parse(&url).map_err(domain)?;
    let (network, partner) =
        admission_network(endpoint, context, parsed.destination(), agreed, network).await?;
    let ticket = endpoint
        .endpoint()
        .open_join_ticket(&url, passphrase, &network)
        .await
        .map_err(domain)?;
    if partner != ticket.is_partner() {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "the ticket creator and the server serving the box disagree",
            partner
        );
        return Err(domain(Outcome::TargetMismatch));
    }
    frontend(context, ticket.declaration.source_label)?;
    refresh_card(endpoint).await;
    let (progress, redemption) = endpoint
        .endpoint()
        .redeem_join_ticket(ticket)
        .await
        .map_err(domain)?;
    Ok(Joined {
        progress,
        redemption,
        partner,
    })
}

/// Read what the transparency log shows of this device now. The other side of a ticket may know
/// nobody here, and believes this device's card by that alone (§4.3, §13.5). A log that cannot be
/// read stops nothing by itself: the SDK refuses a card without any proof.
async fn refresh_card(endpoint: &EndpointRuntime) {
    let refreshed = async {
        let kt = endpoint.kt_reader().await?;
        let endpoint = endpoint.endpoint();
        endpoint.refresh_own_lookup(&kt).await.map_err(domain)
    };
    if let Err(error) = refreshed.await {
        note!(
            Debug,
            Step::Discovery,
            "what the log shows of this device was not read again",
            outcome = error.outcome()
        );
    }
}

/// A shortener is called with the creator's own shlink key, held as a sealed secret and used
/// through the custodian's bound shlink adapter (§13.7, E5). That is an S2 use, which needs SC-1
/// or SC-2 custody and X1 or X2 on the path of use (§7.11, §12.6): the refusal `secret.use`
/// gives, before anything is created. Whether the request itself is well formed is decided
/// first, so a ticket or a handle with a shortener is refused as the policy refuses it,
/// whatever the custody. So is a key for the operator's shared server that was made as one for the
/// person's own, before the operator named the server; what it shortened is still removed with it.
pub(super) async fn shortener_of(
    input: &rtk_api::dto::LinkCreateRequest,
    context: &DispatchContext,
) -> Result<Option<rtk_sdk::links::ShortenSpec>> {
    let Some(shortener) = &input.shortener else {
        return Ok(None);
    };
    let spec = rtk_sdk::links::ShortenSpec {
        origin: shortener.origin.clone(),
        credential: shortener.credential,
        max_visits: u32::try_from(shortener.max_visits)
            .map_err(|_| Error::malformed("shortener visit limit"))?,
        tags: shortener.tags.clone(),
    };
    spec.check(input.level, input.verb).map_err(domain)?;
    match crate::secret_state::briefing_policy(&context.state_dir, spec.credential) {
        Ok(policy) => {
            for clause in &policy.uses {
                context.config.require_shared_hosting(clause)?;
            }
        }
        // A key this device doesn't know is refused where it would be used.
        Err(error) if error.outcome() == Outcome::NotFound => {}
        Err(error) => return Err(error),
    }
    let classes = context.current_classes().await;
    if classes.custodian == rtk_types::CustodianClass::Sc3
        || classes.enforcement == rtk_types::EnforcementClass::X0
    {
        return Err(Error::refused(
            Outcome::UnsupportedForRecipient,
            "a shortener's key is an S2 use and needs SC-1 or SC-2 custody and X1 or X2 on the path of use",
        ));
    }
    Ok(Some(spec))
}

pub(super) async fn serving_defaults(
    endpoint: &EndpointRuntime,
    input: &rtk_api::dto::LinkCreateRequest,
) -> Result<(rtk_policy::RetrievalMode, rtk_types::Timestamp)> {
    let expiry = match input.expiry {
        Some(expiry) => expiry,
        None => {
            let settings = endpoint
                .endpoint()
                .operational_defaults()
                .await
                .map_err(domain)?;
            let lifetime = rtk_links::machine::default_lifetime(input.level, input.verb, &settings);
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Disclosure,
                "applied deployment link lifetime",
                level = input.level,
                lifetime
            );
            endpoint
                .endpoint()
                .now()
                .checked_add(lifetime)
                .ok_or_else(|| Error::malformed("link lifetime"))?
        }
    };
    Ok((
        input
            .mode
            .unwrap_or_else(|| rtk_links::machine::default_mode(input.level, input.verb)),
        expiry,
    ))
}

async fn create(
    operation: OperationId,
    input: rtk_api::dto::LinkCreateRequest,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    if input.approval.is_some() {
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "a creation approval is given through its ceremony",
        ));
    }
    if (input.receive_for.is_some() || input.drop_offer.is_some())
        && (input.verb != rtk_policy::LinkVerb::Post
            || input.expiry.is_none()
            || input.drop_offer.is_some()
                && (input.receive_for.is_some() || input.secret_intake.is_some()))
    {
        return Err(Error::malformed(
            "a named drop box needs a fixed expiry and one receiver",
        ));
    }
    let (mode, expiry) = serving_defaults(endpoint, &input).await?;
    if let Some(creator) = input.receive_for {
        if mode != rtk_policy::RetrievalMode::Repeatable
            || input.shortener.is_some()
            || input.passphrase_transfer.is_some()
            || !input.messages.is_empty()
            || !input.rights.is_empty()
            || input.gateway.is_some()
            || input.gateway_endpoint.is_some()
            || input.join.is_some()
            || input.enroll.is_some()
        {
            return Err(Error::malformed("only the creator publishes a drop box"));
        }
        let uses = input
            .uses
            .ok_or_else(|| Error::malformed("a drop box needs its quota"))?;
        let intake = match &input.secret_intake {
            Some(metadata) => Some(intake_of(&input, metadata, endpoint, context).await?),
            None => None,
        };
        let offer = endpoint
            .endpoint()
            .offer_drop_box(
                input.space,
                creator,
                input.level,
                expiry,
                uses,
                intake.as_ref().map(|(_, key)| key.clone()),
            )
            .await
            .map_err(domain)?;
        let link = offer.statement.link;
        if let Some((intake, _)) = intake {
            crate::link_duties::save_intake(context, link, &intake)?;
        }
        let bytes = rtk_codec::to_vec(&offer).map_err(domain)?;
        return crate::api::completed(
            operation,
            rtk_api::dto::LinkView {
                drop_offer: Some(data_encoding::BASE64URL_NOPAD.encode(&bytes)),
                sharing_notice: format!(
                    "This receiving offer authorizes {creator} to publish one drop box. Give that member drop_offer. No link is live yet."
                ),
                link,
                level: input.level,
                verb: input.verb,
                mode,
                expiry,
                uses: Some(uses),
                public_url: String::new(),
                skipped: 0,
                credential_transfer: None,
                credential_size: None,
                credential_proposal: None,
                revoked: false,
                short_url: None,
                shortened_without_url: false,
                shortener_outcome: None,
                short_url_cleanup: None,
                redemptions: 0,
                join: None,
                enrolling: None,
                enroll_problem: None,
                leaked: false,
            },
        );
    }
    let offer = match &input.drop_offer {
        None => None,
        Some(text) if text.len() <= 4096 => {
            let bytes = data_encoding::BASE64URL_NOPAD
                .decode(text.as_bytes())
                .map_err(|_| Error::malformed("drop offer"))?;
            Some(rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed("drop offer"))?)
        }
        _ => return Err(Error::malformed("drop offer size")),
    };
    let shortener = shortener_of(&input, context).await?;
    let gateway = gateway_of(&input)?;
    if matches!(
        input.verb,
        rtk_policy::LinkVerb::JoinGuest | rtk_policy::LinkVerb::Enroll
    ) {
        refresh_card(endpoint).await;
    }
    let drop = match input.verb {
        rtk_policy::LinkVerb::View if input.uses.is_none() && input.secret_intake.is_none() => None,
        rtk_policy::LinkVerb::Post => Some(
            input
                .uses
                .ok_or_else(|| Error::malformed("a drop box needs its quota"))?,
        ),
        rtk_policy::LinkVerb::View => return Err(Error::malformed("a quota is for a drop box")),
        rtk_policy::LinkVerb::JoinGuest | rtk_policy::LinkVerb::Enroll => None,
    };
    // A link that names no thread lets its guests write in the space's main thread.
    let main_thread = match &input.join {
        Some(join) if join.threads.is_empty() => Some(
            endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?
                .main_thread,
        ),
        _ => None,
    };
    let join = match (input.verb, &input.join) {
        (rtk_policy::LinkVerb::JoinGuest, Some(join)) => Some(rtk_sdk::links::JoinSpec {
            threads: join.threads.iter().copied().chain(main_thread).collect(),
            approve_on_redeem: join.approve_on_redeem,
            uses: input.uses.unwrap_or(1),
            projection: join.projection,
        }),
        (rtk_policy::LinkVerb::JoinGuest, None) => {
            return Err(Error::malformed("a join link names its guests' threads"));
        }
        (_, None) => None,
        (_, Some(_)) => return Err(Error::malformed("only a join link admits guests")),
    };
    let enroll = match &input.enroll {
        None => None,
        Some(enroll) => {
            let (kind, custody) = crate::identity::ticket_principal(enroll.principal.clone())?;
            // A link names no operator, and a service is enrolled only with one.
            if custody != rtk_types::KeyCustody::PrincipalHeld {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "a service enrolls by ticket and not by link",
                ));
            }
            let org_ticket = match &enroll.org_ticket {
                Some(input) => Some(hold_org_ticket(input, endpoint, context).await?),
                None => {
                    // Only who keeps the org's identity authority can enroll whoever redeems it.
                    crate::identity::org_authority(endpoint).await?;
                    None
                }
            };
            Some(rtk_sdk::EnrollSpec {
                kind,
                approve_on_redeem: enroll.approve_on_redeem,
                org_ticket,
            })
        }
    };
    // A secret box's deposits are sealed to a key only the custodian holds (§13.5).
    let intake = match &input.secret_intake {
        None => None,
        Some(metadata) => Some(intake_of(&input, metadata, endpoint, context).await?),
    };
    let secret_receiver = intake
        .as_ref()
        .map(|(_, recipient)| rtk_links::machine::DropReceiver {
            principal: endpoint.principal(),
            age_recipient: recipient.clone(),
            secret: true,
        });
    let pass = passphrase_of(context, input.passphrase_transfer).await?;
    create_native(
        operation,
        Native {
            default_expiry: input.expiry.is_none(),
            link: rtk_sdk::links::LinkCreate {
                space: input.space,
                level: input.level,
                verb: input.verb,
                mode,
                messages: input.messages,
                expiry,
                rights: input.rights.into_iter().collect(),
                paste: false,
                drop: drop.map(|uses| rtk_sdk::links::DropSpec {
                    offer,
                    uses,
                    secret_receiver,
                }),
                shortener,
                join,
                enroll,
            },
            pass,
            gateway,
            intake: intake.map(|(intake, _)| intake),
        },
        endpoint,
        context,
    )
    .await
}

/// Keep the org's ticket that an enrollment link is to hand over, once its secret opens it.
async fn hold_org_ticket(
    input: &rtk_api::dto::OrgTicketInput,
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<rtk_identity::EnrollmentTicketId> {
    let ticket = input
        .ticket
        .decode()
        .map_err(|_| Error::malformed("org enrollment ticket"))?;
    let bearer = super::transfer::read_completed(context, input.bearer_transfer, 32).await?;
    let token = crate::roles::enrollment::bearer_token(&bearer)?;
    endpoint
        .endpoint()
        .enrollment_proof(&ticket, &token)
        .map_err(domain)?;
    endpoint
        .endpoint()
        .hold_org_ticket(ticket, bearer)
        .await
        .map_err(domain)
}

/// The gateway an L3 request names, with the declaration its creator gives (§13.8).
pub(super) fn gateway_of(
    input: &rtk_api::dto::LinkCreateRequest,
) -> Result<Option<rtk_sdk::links::NamedGateway>> {
    match (input.level, input.gateway, &input.gateway_endpoint) {
        (rtk_types::LinkLevel::L3, Some(principal), Some(endpoint)) => {
            Ok(Some(rtk_sdk::links::NamedGateway {
                principal,
                origin: endpoint.origin.clone(),
                declaration: rtk_policy::GatewayDeclaration {
                    operator: endpoint.operator.clone(),
                    infrastructure: endpoint.infrastructure.clone(),
                    host_independent: endpoint.host_independent,
                },
            }))
        }
        (rtk_types::LinkLevel::L3, ..) => Err(Error::refused(
            Outcome::PolicyDenied,
            "an L3 link names its gateway and the gateway's declaration",
        )),
        (_, None, None) => Ok(None),
        _ => Err(Error::refused(
            Outcome::PolicyDenied,
            "only an L3 link is served through a gateway",
        )),
    }
}

/// A secret box's intake and the age recipient its custodian derives for it.
async fn intake_of(
    input: &rtk_api::dto::LinkCreateRequest,
    metadata: &rtk_api::dto::SecretMetadataInput,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<(crate::link_duties::Intake, String)> {
    if input.verb != rtk_policy::LinkVerb::Post || metadata.space != input.space {
        return Err(Error::malformed("secret intake is a drop box of its space"));
    }
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    custodian.ingests_locally()?;
    crate::ops::secret::check_intake(metadata, endpoint, context).await?;
    // The same request names the same box, so a retried creation finds the same link.
    let drop_box = rtk_proto::tagged_digest(
        "ratatoskr.daemon.secret-drop-box/1",
        &(
            endpoint.device(),
            serde_json::to_string(input).map_err(|_| Error::malformed("box"))?,
        ),
    )
    .map_err(domain)?;
    let recipient = custodian.drop_box_recipient(drop_box).await?;
    Ok((
        crate::link_duties::Intake {
            drop_box,
            metadata: metadata.clone(),
        },
        recipient,
    ))
}

/// One planned creation and what the daemon keeps or does beside it.
struct Native {
    default_expiry: bool,
    link: rtk_sdk::links::LinkCreate,
    pass: Option<zeroize::Zeroizing<Vec<u8>>>,
    gateway: Option<rtk_sdk::links::NamedGateway>,
    intake: Option<crate::link_duties::Intake>,
}

/// Plan, run and report one creation, staging the creator's private factor for the caller.
async fn create_native(
    operation: OperationId,
    native: Native,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    let Native {
        default_expiry,
        link: native,
        pass,
        gateway,
        intake,
    } = native;
    let info = endpoint
        .endpoint()
        .space_info(native.space)
        .await
        .map_err(domain)?;
    frontend(context, info.label)?;
    let origin = broker_origin(endpoint, context).await?;
    let client = endpoint.sequencer_for(native.space).await?;
    if native.level == rtk_types::LinkLevel::L0 {
        client
            .ensure_admission_key(native.space)
            .await
            .map_err(domain)?;
    }
    let shortener = native.shortener.clone();
    let prepared = match gateway {
        Some(gateway) if default_expiry => {
            endpoint
                .endpoint()
                .prepare_default_gateway_link(native, origin, gateway)
                .await
        }
        Some(gateway) => {
            endpoint
                .endpoint()
                .prepare_gateway_link(native, origin, gateway)
                .await
        }
        None => endpoint.endpoint().prepare_link(native, origin, pass).await,
    }
    .map_err(uncopied)?;
    // Deposits are imported under this from the moment the box serves.
    if let Some(intake) = &intake {
        crate::link_duties::save_intake(context, prepared.link, intake)?;
    }
    let created = match client.create_link(prepared.link).await {
        Ok(created) => created,
        Err(rtk_sdk::SdkError::Outcome(Outcome::DurablyQueued))
            if prepared.declaration.level == rtk_types::LinkLevel::L3 =>
        {
            return crate::api::reported(
                operation,
                Outcome::DurablyQueued,
                None,
                Some(
                    "Gateway link awaiting a human decision. Approvers can use rtk approval list. Repeat the same creation after confirmation.",
                ),
            );
        }
        Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
            return crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                None,
            );
        }
        Err(error) => return Err(uncopied(error)),
    };
    // The creation is durable; what follows only hands the creator its factor, and its failure
    // is never reported as a failed creation.
    let continuation = async {
        let mut view = link_view(created.summary.clone(), None);
        // The link is live without its short name, whatever the shortener answers (§10.6).
        if let Some(spec) = shortener {
            let uses = crate::bound_use::BoundUses::default();
            let system = crate::link_duties::shortener(context, endpoint, &uses, &spec);
            match client.shorten_link(view.link, &system).await {
                Ok(short) => view.short_url = Some(short.as_str().to_owned()),
                Err(error) => {
                    if let Ok((_, true)) = endpoint.endpoint().link_shortening(view.link).await {
                        view.shortened_without_url = true;
                    } else {
                        view.shortener_outcome = Some(rtk_types::HasOutcome::outcome(&error));
                    }
                }
            }
        }
        let handoff = match &created.credential {
            Some(_) if view.level == rtk_types::LinkLevel::L3 => {
                Some(gateway_handoff(endpoint, view.link).await?)
            }
            Some(bytes) => Some(zeroize::Zeroizing::new(bytes.to_vec())),
            None => None,
        };
        if let Some(bytes) = handoff {
            view.credential_transfer = Some(super::transfer::stage_bytes(context, &bytes).await?);
            view.credential_size =
                Some(u32::try_from(bytes.len()).map_err(|_| Error::malformed("link credential"))?);
        }
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        crate::api::completed(operation, view)
    };
    continuation.await.map_err(|_| {
        Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "link created; local continuation unavailable",
        )
    })
}

/// Why no link was made: for a person who did not decide yet, or not in time for this message, that
/// what they write may leave its space (§12.9), and for a holder whose right the server does not know.
fn uncopied(error: rtk_sdk::SdkError) -> Error {
    let outcome = error.outcome();
    if matches!(error, rtk_sdk::SdkError::LinkRightUntold) {
        return Error::refused(
            outcome,
            "you may make this link, but the server does not know that yet. The device of an administrator or role editor of the space tells it, soon after it is connected. Nothing was made. Repeat the same command then",
        );
    }
    let reason = match outcome {
        Outcome::PolicyStaleSyncRequired => {
            "a link copies a message out of its space, and there is no decision in force of whoever wrote it that this is allowed. For what you write yourself, run `rtk consent publish-derivatives --args '{\"space\": \"SPACE\", \"value\": \"allow\"}'`. It counts for what you send there from then on, so send the message again and make the link of that one. Somebody else decides for their own messages, and that counts while their daemon is connected"
        }
        Outcome::DeclinedByRecipientPolicy => {
            "whoever wrote this message does not allow that it leaves its space, or wrote it before they allowed that. If it is yours and you allow it now, send it again and make the link of that one"
        }
        _ => return domain(error),
    };
    Error::refused(outcome, reason)
}

/// What a new L3 link's creator hands the gateway operator and its readers.
async fn gateway_handoff(
    endpoint: &EndpointRuntime,
    link: rtk_types::LinkId,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let handoff = endpoint
        .endpoint()
        .gateway_handoff(link)
        .await
        .map_err(domain)?;
    let handoff = rtk_api::dto::LinkGatewayHandoff {
        public_url: handoff.public_url,
        authorization: handoff.authorization.to_string(),
        creation: serde_json::to_value(&handoff.creation)
            .map_err(|_| Error::malformed("gateway creation"))?,
    };
    serde_json::to_vec(&handoff)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| Error::malformed("gateway handoff"))
}

/// The one-off share (§13.10): the content is a message in a transient note-to-self space of
/// the creator, and the link is an ordinary L1 (L2 with a passphrase) `view` of it.
async fn paste(
    operation: OperationId,
    input: rtk_api::dto::PasteRequest,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    if input.passphrase_proposal.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a passphrase proposal is not a decryption factor; use the private passphrase handoff",
        ));
    }
    if input.content.expires_at.is_some() || input.content.expires_after.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "use the paste expiry",
        ));
    }
    const LIMIT: u64 = 700 * 1024;
    let intent = rtk_proto::tagged_digest(
        "ratatoskr.daemon.paste-intent/1",
        &(endpoint.device(), &input),
    )
    .map_err(domain)?;
    let pass = passphrase_of(context, input.passphrase_transfer).await?;
    let template = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Solo);
    let space = endpoint
        .endpoint()
        .prepare_paste(intent, input.expiry, template)
        .await
        .map_err(domain)?;
    frontend(
        context,
        endpoint
            .endpoint()
            .space_info(space)
            .await
            .map_err(domain)?
            .label,
    )?;
    endpoint.publish_space(space).await?;
    let client = endpoint.sequencer().await?;
    let outbox = match endpoint
        .endpoint()
        .paste_note(intent)
        .await
        .map_err(domain)?
    {
        // A retry: the first attempt queued the note, whose attachment is not prepared again.
        Some(outbox) => outbox,
        None => {
            let reader = super::transfer::reader(context, input.content.source, LIMIT).await?;
            let attachment = endpoint
                .endpoint()
                .prepare_attachment(
                    space,
                    reader,
                    input.content.name,
                    input.content.media_type,
                    LIMIT,
                    client.as_ref(),
                )
                .await
                .map_err(domain)?;
            endpoint
                .endpoint()
                .queue_paste(intent, attachment)
                .await
                .map_err(domain)?
        }
    };
    client
        .wait_accepted(outbox, std::time::Duration::from_secs(30))
        .await
        .map_err(domain)?;
    let message = endpoint
        .endpoint()
        .paste_message(intent)
        .await
        .map_err(domain)?;
    create_native(
        operation,
        Native {
            default_expiry: false,
            link: rtk_sdk::links::LinkCreate {
                space,
                level: if pass.is_some() {
                    rtk_types::LinkLevel::L2
                } else {
                    rtk_types::LinkLevel::L1
                },
                verb: rtk_policy::LinkVerb::View,
                mode: if input.once {
                    rtk_policy::RetrievalMode::Once
                } else {
                    rtk_policy::RetrievalMode::Repeatable
                },
                messages: vec![message],
                expiry: input.expiry,
                rights: Default::default(),
                paste: true,
                drop: None,
                shortener: None,
                join: None,
                enroll: None,
            },
            pass,
            gateway: None,
            intake: None,
        },
        endpoint,
        context,
    )
    .await
}

/// The URL with its key fragment that opens `link`: the caller's private handoff, or, for a link
/// this endpoint created, the creator's own factor.
async fn holder_url(
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
    link: rtk_types::LinkId,
    transfer: Option<rtk_api::dto::TransferId>,
    allow_short: bool,
) -> Result<zeroize::Zeroizing<String>> {
    let bytes = match transfer {
        Some(id) => super::transfer::read_completed(context, id, 4096).await?,
        None => {
            link_scope(endpoint, context, link).await?;
            endpoint
                .endpoint()
                .link_credential(link)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "link credential"))?
        }
    };
    // Either the creator's private export or a URL as it was shared.
    let url = if bytes.starts_with(b"rtk-link-credential/1") {
        rtk_sdk::links::LinkCredential::parse(&bytes)
            .and_then(|credential| credential.share_url())
            .map_err(domain)?
    } else {
        zeroize::Zeroizing::new(
            std::str::from_utf8(&bytes)
                .map_err(|_| Error::malformed("link URL"))?
                .trim()
                .to_owned(),
        )
    };
    let mut parsed = rtk_links::urls::OpenUrl::parse(&url).map_err(domain)?;
    if !allow_short {
        parsed.verify_final_origin().map_err(domain)?;
    } else if parsed.verify_final_origin().is_err() {
        let network = endpoint
            .link_network(parsed.destination().origin().as_str())
            .await?;
        rtk_links::client::resolve_box(&network, &mut parsed)
            .await
            .map_err(domain)?;
    }
    let public =
        rtk_links::urls::PublicLinkUrl::parse(parsed.destination().url()).map_err(domain)?;
    if public.id() != link {
        return Err(Error::refused(Outcome::TargetMismatch, "link URL"));
    }
    parsed.fragment.share(public.as_str()).map_err(domain)
}

async fn passphrase_of(
    context: &DispatchContext,
    transfer: Option<rtk_api::dto::TransferId>,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    match transfer {
        Some(id) => Ok(Some(
            super::transfer::read_completed(context, id, 4096).await?,
        )),
        None => Ok(None),
    }
}

/// The network that reaches the origin a holder's URL names.
async fn network_for(endpoint: &EndpointRuntime, url: &str) -> Result<rtk_net::Network> {
    let parsed = rtk_links::urls::OpenUrl::parse(url).map_err(domain)?;
    endpoint
        .link_network(parsed.destination().origin().as_str())
        .await
}

/// `link.open` and `link.redeem` (§13.4): fetch the box with only the public URL, decrypt it
/// here and show its messages. `GET` never consumes; only redeeming does.
async fn open(
    operation: OperationId,
    input: rtk_api::dto::LinkOpenRequest,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    if input.capability_ref.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a capability reference is not a link decryption factor",
        ));
    }
    let url = holder_url(
        endpoint,
        context,
        input.link,
        input.credential_transfer,
        true,
    )
    .await?;
    let passphrase = passphrase_of(context, input.passphrase_transfer).await?;
    let network = network_for(endpoint, &url).await?;
    let snapshot = endpoint
        .endpoint()
        .open_snapshot(
            &url,
            passphrase,
            operation == OperationId::LinkRedeem,
            &network,
        )
        .await
        .map_err(domain)?;
    let items = snapshot
        .messages
        .into_iter()
        .map(|message| endpoint.endpoint().snapshot_view(message).map_err(domain))
        .collect::<Result<Vec<_>>>()?;
    crate::api::completed(
        operation,
        rtk_api::dto::LinkSnapshotView {
            skipped: snapshot.skipped.len(),
            items,
            next_cursor: None,
        },
    )
}

/// `link.post` (§13.5): deposit the caller's age ciphertext, sealed to the box's receiver,
/// into a drop box. The first post opens the box (its provenance verified against the creator)
/// and keeps what posting needs; the bearer factor never leaves this endpoint's store. For a
/// secret drop box the ciphertext is the custodian's sealed deposit and this device signs the
/// depositor authorization over exactly it.
async fn post(
    operation: OperationId,
    input: rtk_api::dto::LinkPostRequest,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    let known = endpoint
        .endpoint()
        .known_drop_box(input.link)
        .await
        .map_err(domain)?;
    let origin = match known {
        Some(known) => known.origin,
        None => {
            let url = holder_url(
                endpoint,
                context,
                input.link,
                input.credential_transfer,
                true,
            )
            .await?;
            let passphrase = passphrase_of(context, input.passphrase_transfer).await?;
            let network = network_for(endpoint, &url).await?;
            endpoint
                .endpoint()
                .open_drop_box(&url, passphrase, &network)
                .await
                .map_err(domain)?
                .origin
        }
    };
    let network = endpoint.link_network(&origin).await?;
    let annotation = endpoint
        .endpoint()
        .post_deposit(input.link, input.ciphertext, &network)
        .await
        .map_err(domain)?;
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    crate::api::completed(
        operation,
        rtk_api::dto::Committed {
            generation: annotation.statement.generation,
            seq: annotation.statement.seq,
        },
    )
}
