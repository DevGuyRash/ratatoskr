//! Bounded TLS REST, long-poll/SSE, MCP and A2A surfaces over the public SDK.
use crate::cursor::PAGE_SIZE;
use crate::{AuthStore, Authenticated, Declaration, Error, Result};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use rtk_sdk::services::{
    api::{self, OperationId, dto},
    env::Clock,
    net,
    types::{DurationMs, HasOutcome, Outcome, PrincipalId, RequestId, Seq, ThreadId, WakeLevel},
};
use rtk_sdk::{BrokerClient, Endpoint};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub(crate) type Body = UnsyncBoxBody<Bytes, Infallible>;
const MAX_CONNECTIONS: usize = 128;
const RESPONSE_WAIT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 2 * 1024 * 1024;

/// What this gateway carries out for a delegate that calls tools (§17.4). Everything else answers
/// `unsupported-for-reach-class`, so an agent is not offered it.
pub(crate) const OPERATIONS: [OperationId; 6] = [
    OperationId::MessageRead,
    OperationId::MessageSend,
    OperationId::Inbox,
    OperationId::RequestSubmit,
    OperationId::Claim,
    OperationId::Result,
];

/// A spend-register replay can take time. Check again immediately before the
/// custodian can make an outside call, independently of the release check.
struct DelegateGate<'a> {
    gateway: &'a Gateway,
    auth: &'a Authenticated,
    gift: rtk_sdk::SecretGift,
}

impl rtk_sdk::secret_driver::Gate for DelegateGate<'_> {
    async fn ask(
        &self,
        call: rtk_sdk::services::custodian::protocol::GateCall,
    ) -> rtk_sdk::Result<rtk_sdk::services::custodian::protocol::GateAnswer> {
        use rtk_sdk::services::custodian::protocol::{GateAnswer, GateCall};
        if matches!(&call, GateCall::Use(_)) {
            if let Err(error) = self.gateway.auth.require_grant(self.auth, self.gift).await {
                return Ok(GateAnswer::Refused(error.outcome));
            }
            if let Err(error) = self
                .gateway
                .endpoint
                .require_secret_standing(self.gift)
                .await
            {
                return Ok(GateAnswer::Refused(error.outcome()));
            }
        }
        rtk_sdk::secret_driver::Gate::ask(&self.gateway.custodian, call).await
    }
}

pub struct Gateway {
    pub(crate) endpoint: Endpoint,
    pub(crate) broker: Arc<BrokerClient>,
    pub(crate) auth: AuthStore,
    /// The gateway's own principal, a member of every space it serves.
    pub principal: PrincipalId,
    pub declaration: Declaration,
    pub(crate) origin: String,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) custodian: crate::CustodianClient,
    pub(crate) links: tokio::sync::RwLock<
        std::collections::BTreeMap<rtk_sdk::services::types::LinkId, Arc<crate::l3::InstalledLink>>,
    >,
    pub(crate) pool: Arc<rtk_sdk::services::crypto::ComputePool>,
    /// Where the transparency log and the host's operator statement are read.
    pub(crate) observer: rtk_sdk::KtSource,
    /// What this gateway is telling the members of each space about itself. Held while a delegate
    /// is announced and registered, so that no list without it goes out in between.
    pub(crate) declarations: crate::inventory::Declarations,
    /// The issuer whose tokens `/mcp` takes, where the operator named one.
    pub(crate) oauth: Option<crate::oauth::OAuth>,
    /// Wakes the upkeep when the members have something new to be told.
    pub(crate) changed: tokio::sync::Notify,
}
impl Gateway {
    #[allow(clippy::too_many_arguments)] // concrete runtime owners and verified deployment inputs
    pub async fn new(
        endpoint: Endpoint,
        broker: Arc<BrokerClient>,
        auth: AuthStore,
        declaration: Declaration,
        origin: String,
        clock: Arc<dyn Clock>,
        custodian: crate::CustodianClient,
        pool: Arc<rtk_sdk::services::crypto::ComputePool>,
        observer: rtk_sdk::KtSource,
    ) -> Result<Self> {
        let principal = endpoint.identity().await?.certificate.statement.principal;
        let parsed: http::Uri = origin
            .parse()
            .map_err(|_| Error::from(Outcome::Malformed))?;
        if parsed.scheme_str() != Some("https")
            || parsed.authority().is_none()
            || parsed.query().is_some()
            || parsed.path() != "/"
        {
            return Err(Outcome::Malformed.into());
        }
        broker.connected(RESPONSE_WAIT).await?;
        custodian.conformance().await?;
        let gateway = Self {
            endpoint,
            broker,
            auth,
            principal,
            declaration,
            origin: origin.trim_end_matches('/').to_owned(),
            clock,
            custodian,
            pool,
            observer,
            declarations: Default::default(),
            changed: Default::default(),
            oauth: None,
            links: Default::default(),
        };
        Ok(gateway)
    }
    /// Who receives what a delegate with these services reads, as its ledger entry names them.
    pub(crate) async fn disclosure(
        &self,
        services: &[crate::DelegateService],
    ) -> Result<rtk_sdk::GatewayRecipients> {
        let host = self.endpoint.broker_operating_parties().await?;
        let names = services.iter().map(|service| service.name.clone());
        Ok(self.declaration.disclosure(&host, names.collect()))
    }
    pub fn auth(&self) -> &AuthStore {
        &self.auth
    }
    /// Accept loop owns every connection, including TLS handshakes, streams and long polls.
    /// Canceling shutdown aborts and joins them before this method returns.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        identity: net::tls::TlsIdentity,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let config = net::tls::server_config(&identity, None, self.clock.clone())
            .map_err(|e| Error::from(e.outcome()))?;
        self.serve_tls(listener, config.into(), shutdown).await
    }
    /// A new connection snapshots the complete managed TLS configuration (§4.9, §5).
    pub async fn serve_tls(
        self: Arc<Self>,
        listener: TcpListener,
        tls: net::tls::ServerTls,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut tasks = JoinSet::new();
        let registrar = self.clone();
        let stop = shutdown.clone();
        tasks.spawn(async move {
            let mut changes = registrar.endpoint.changes();
            loop {
                tokio::select! {
                    _=stop.cancelled()=>break,
                    changed=changes.changed()=>{
                        if changed.is_err(){break;}
                        if registrar.endpoint.startup_state()==rtk_sdk::StartupState::Normal {
                            let _=registrar.broker.register_endpoint_state().await;
                        }
                    }
                }
            }
        });

        let mut failure = None;
        loop {
            tokio::select! {
                _=shutdown.cancelled()=>break,
                Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
                accepted=listener.accept(),if tasks.len()<MAX_CONNECTIONS=>{
                    let (socket,peer)=match accepted {
                        Ok(value)=>value,
                        Err(error) if net::retryable_accept(&error) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                        Err(_)=>{failure=Some(Error::new(Outcome::Failed,"gateway accept failed"));break;}
                    };
                    let Some(config) = tls.current() else { drop(socket); continue; };
                    let acceptor=tokio_rustls::TlsAcceptor::from(config);let gateway=self.clone();
                    tasks.spawn(async move {
                        let Ok(Ok(tls))=tokio::time::timeout(Duration::from_secs(5),acceptor.accept(socket)).await else{return;};
                        let service=hyper::service::service_fn(move|request|gateway.clone().respond(request,peer.ip()));
                        let mut builder=hyper::server::conn::http1::Builder::new();
                        builder.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_headers(64);
                        let _=builder.serve_connection(TokioIo::new(tls),service).await;
                    });
                }
            }
        }
        tasks.shutdown().await;
        failure.map_or(Ok(()), Err)
    }
    async fn respond(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: std::net::IpAddr,
    ) -> std::result::Result<Response<Body>, Infallible> {
        let response = self.handle(request, peer).await.unwrap_or_else(|e| {
            json_response(
                if matches!(e.outcome, Outcome::PolicyDenied | Outcome::SignatureInvalid)
                    && e.reason != "credential-in-url"
                {
                    401
                } else {
                    400
                },
                serde_json::json!({"outcome":e.outcome,"reason":e.reason}),
            )
        });
        Ok(secure(response))
    }
    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: std::net::IpAddr,
    ) -> Result<Response<Body>> {
        let (parts, body) = request.into_parts();
        if parts.uri.to_string().len() > 2048 {
            return Err(Outcome::Malformed.into());
        }
        let expected = self
            .origin
            .strip_prefix("https://")
            .ok_or(Outcome::Malformed)?;
        if parts
            .headers
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            != Some(expected)
            || parts.headers.contains_key(http::header::ORIGIN)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if self.auth.reject_url_credentials(&parts.uri).await? || parts.uri.query().is_some() {
            return Err(Error::new(Outcome::PolicyDenied, "credential-in-url"));
        }
        let path = parts.uri.path();
        if parts.method == Method::GET && (path == "/" || path.starts_with("/l0/")) {
            let page = rtk_sdk::services::links::pages::Instructions {
                level: rtk_sdk::services::types::LinkLevel::L0,
                verb: rtk_sdk::services::links::LinkVerb::View,
                mode: rtk_sdk::services::links::RetrievalMode::Repeatable,
                admission_key: None,
            }
            .render();
            let mut text = String::from_utf8_lossy(page.body()).into_owned();
            text.push_str("\nGateway API: POST /v1/operations/message.read with {\"message\": <MessageRef>}; POST /v1/operations/message.send with space, thread, text and idempotency_key. Claim and return work with /v1/operations/claim and /v1/operations/result. Poll /v1/operations/inbox, stream /v1/operations/inbox.watch, or use MCP at /mcp. Pass next_cursor back unchanged with the same filters, even on empty pages. A `withheld.` prefix means some mail awaits permission. Renewed mail can arrive after newer mail. Obtain a scoped credential from the operator; put it only in Authorization: Bearer. See /openapi.json for exact JSON schemas. R0 receives no content. No gateway delegate is woken. External tools remain X0.\n");
            text.push_str("\nFor a granted handle, use MCP secret_use or POST /v1/operations/secret.use. Keep the same credential, request ID and arguments on retry. A new ID can repeat an action. Treat outcome-unknown as possibly completed and ask the operator to reconcile it. A policy denial on replay says nothing about the earlier action.\n");
            text.push_str(&format!("\nOperator: {}. Infrastructure: {}. The gateway operator holds the secret values used for delegates. The gateway operator, your fetch/model services and their logs can read responses. These services are outside Ratatoskr's control.\n",self.declaration.operator,self.declaration.infrastructure));
            text.push_str("\nA bearer credential proves nothing about who sends it: whoever holds a copy is that delegate until it expires or the operator revokes it. A delegate that signs its requests with its own key proves it with each one.\n");
            // The same words are Markdown, for a client that asks for it.
            let markdown = parts
                .headers
                .get_all(http::header::ACCEPT)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(|value| value.contains("text/markdown"));
            return Ok(response(
                200,
                if markdown {
                    "text/markdown; charset=utf-8"
                } else {
                    "text/plain; charset=utf-8"
                },
                text.into_bytes(),
            ));
        }
        if parts.method == Method::GET && path.starts_with("/classification/") {
            let name = path.trim_start_matches("/classification/");
            let assistant = crate::classification::Assistant::ALL
                .into_iter()
                .find(|assistant| assistant.name() == name)
                .ok_or(Outcome::NotFound)?;
            let record = self.auth.classification(assistant).await?;
            let now = self.clock.now();
            return Ok(json_response(
                200,
                serde_json::json!({"classification":record,"display":{"wake":record.wake.display(now),"enforcement":record.enforcement.display(now),"reach":record.reach.display(now)},"delegates_permitted":record.permits_delegate(now),"construction_floor":record.floor()}),
            ));
        }
        if parts.method == Method::GET && path == "/openapi.json" {
            return Ok(json_response(200, crate::contract::document(&self.origin)));
        }
        if parts.method == Method::GET && path == "/.well-known/agent-card.json" {
            return Ok(json_response(
                200,
                serde_json::json!({"name":"Ratatoskr gateway","description":"Declared plaintext A2A recipient; delegated request/result operations, no authority from prose.","url":format!("{}/a2a",self.origin),"evidence":rtk_sdk::services::env::evidence_reference(),"version":env!("CARGO_PKG_VERSION"),"protocolVersion":"0.3.0","capabilities":{"streaming":false},"securitySchemes":{"delegate":{"type":"http","scheme":"bearer"}},"security":[{"delegate":[]}],"defaultInputModes":["application/json"],"defaultOutputModes":["application/json"],"skills":[{"id":"request-result","name":"Delegated requests and results","description":"Explicit Ratatoskr operations under caller authority","tags":["communication"]}],"operator":self.declaration.operator,"infrastructure":self.declaration.infrastructure}),
            ));
        }
        if parts.method == Method::GET
            && matches!(path, crate::oauth::METADATA | crate::oauth::ROOT_METADATA)
            && let Some(oauth) = &self.oauth
        {
            return Ok(json_response(200, oauth.metadata()));
        }
        if path.starts_with("/l/") && matches!(parts.method, Method::GET | Method::POST) {
            return self
                .serve_l3(path, &parts.method, &parts.headers, body, peer)
                .await;
        }
        if parts.method != Method::POST {
            return Ok(response(404, "text/plain", b"Not found.\n".to_vec()));
        }
        let mut headers = parts.headers;
        let mut scopes = None;
        let permit = match self.auth.admit(&headers).await? {
            Some(permit) => permit,
            // Only a definite miss may cross the issuer boundary.
            None if path == "/mcp" => {
                let Some(oauth) = &self.oauth else {
                    return Err(Outcome::PolicyDenied.into());
                };
                match oauth.sign_in(&headers, self.clock.now()).await {
                    Ok(client) => {
                        headers = client.headers;
                        scopes = Some(client.scopes);
                    }
                    Err(status) => return Ok(oauth_refusal(oauth, status, None)),
                }
                self.auth
                    .admit(&headers)
                    .await?
                    .ok_or(Outcome::PolicyDenied)?
            }
            None => return Err(Outcome::PolicyDenied.into()),
        };
        let bytes = read_body(body).await?;
        let mut authenticated = self
            .auth
            .authenticate(
                parts.method.clone(),
                format!(
                    "{}{}",
                    self.origin,
                    parts.uri.path_and_query().map_or("/", |v| v.as_str())
                )
                .parse()
                .map_err(|_| Error::from(Outcome::Malformed))?,
                headers,
                Zeroizing::new(bytes.to_vec()),
            )
            .await?;
        authenticated._permit = Some(permit);
        authenticated.scopes = scopes;
        if path == "/mcp" {
            return self.mcp(authenticated, &bytes).await;
        }
        if path == "/a2a" {
            return self.a2a(authenticated, &bytes).await;
        }
        let name = path
            .strip_prefix("/v1/operations/")
            .ok_or(Outcome::NotFound)?;
        let id: OperationId = name
            .parse()
            .map_err(|_| Error::from(Outcome::UnsupportedForReachClass))?;
        if !offers(id) {
            return Err(Error::new(
                Outcome::UnsupportedForReachClass,
                "this gateway does not serve that operation. /openapi.json lists those it does",
            ));
        }
        let request = decode(id, &bytes)?;
        if let api::Request::InboxWatch(args) = request {
            return self.stream(authenticated, args).await;
        }
        let value = self.execute(&authenticated, request).await;
        let mut response = json_response(200, operation_response(id, value));
        if id == OperationId::SecretUse {
            response.headers_mut().insert(
                "x-ratatoskr-agent-enforcement",
                http::HeaderValue::from_static("X0"),
            );
            response.headers_mut().insert(
                "x-ratatoskr-custodian",
                http::HeaderValue::from_static(self.custodian.class().as_str()),
            );
        }
        Ok(response)
    }
    async fn secret_use(
        &self,
        auth: &Authenticated,
        args: dto::SecretUseRequest,
        digest: [u8; 32],
    ) -> Result<serde_json::Value> {
        let registration = &auth.registration;
        self.custodian.conformance().await?;
        if self.custodian.class() == rtk_sdk::services::types::CustodianClass::Sc3 {
            return Err(Error::new(
                Outcome::UnsupportedForRecipient,
                "SC-3 custody cannot serve S2 uses. External tools remain X0",
            ));
        }
        let gift = registration
            .gifts
            .iter()
            .find(|gift| args.space == registration.space && gift.handle == args.handle)
            .copied()
            .ok_or_else(|| {
                Error::new(Outcome::NotFound, "no such handle in this delegate's grant")
            })?;
        self.auth.require_grant(auth, gift).await?;
        let gate = DelegateGate {
            gateway: self,
            auth,
            gift,
        };
        let result = Box::pin(self.endpoint.use_gateway_secret(
            &self.broker,
            &self.observer,
            &gate,
            registration.principal,
            digest,
            registration.secret_scope()?,
            gift,
            args,
        ))
        .await;
        let output = result.map_err(|error| match error.outcome() {
            outcome @ Outcome::SecretUseDenied { .. } => Error::new(
                outcome,
                "this generation has ended or its policy refuses the use",
            ),
            Outcome::UnsupportedForReachClass => Error::new(
                Outcome::UnsupportedForReachClass,
                "only bound uses are available to a gateway delegate. Its tools remain X0",
            ),
            _ => Error::from(error),
        })?;
        self.auth.require_grant(auth, gift).await?;
        value(output)
    }

    async fn execute(
        &self,
        auth: &Authenticated,
        request: api::Request,
    ) -> Result<serde_json::Value> {
        use rtk_sdk::services::env::log::{self, Context, Step};
        api::operation_context(request.operation(), Context::incoming(None))
            .scope(log::observe(
                Step::Gateway,
                None,
                self.execute_inner(auth, request),
            ))
            .await
    }

    async fn execute_inner(
        &self,
        auth: &Authenticated,
        request: api::Request,
    ) -> Result<serde_json::Value> {
        if !matches!(&request, api::Request::SecretUse(_)) {
            self.custodian.conformance().await?;
        }
        let registration = &auth.registration;
        if let Some(outcome) = request.operation().spec().build_refusal() {
            return Err(Error::new(
                outcome,
                request
                    .operation()
                    .spec()
                    .build_refusal_reason()
                    .unwrap_or("capability unavailable in this build"),
            ));
        }
        match request {
            api::Request::MessageRead(args) => {
                let entry = self
                    .endpoint
                    .history_entry(args.message)
                    .await?
                    .ok_or(Outcome::NotFound)?;
                if entry.message != args.message
                    || entry.message.space != registration.space
                    || !registration.threads.contains(&entry.thread)
                {
                    return Err(Outcome::NotFound.into());
                }
                let context = auth.context(random_request())?;
                let read = self
                    .endpoint
                    .delegate(context)
                    .prepare_read(args.message, self.disclosure(&registration.services).await?)
                    .await
                    .map_err(private_error)?;
                value(read.view)
            }
            api::Request::MessageSend(args) => {
                if args.space != registration.space {
                    return Err(Outcome::NotFound.into());
                }
                let thread = self
                    .post_thread(registration, args.thread, args.reply_to)
                    .await?;
                if args.wake != WakeLevel::None
                    || !args.wake_targets.is_empty()
                    || args.quote.is_some()
                    || !args.attachments.is_empty()
                    || !args.refs.is_empty()
                    || !args.mentions.is_empty()
                    || !args.role_mentions.is_empty()
                    || !args.audience.is_empty()
                    || (args.automatic.is_some() && args.reply_to.is_none())
                    || args.burn.is_some()
                    || args.retention.is_some()
                    || args.derivative_policy.is_some()
                {
                    return Err(Outcome::UnsupportedForReachClass.into());
                }
                let endpoint = self.endpoint.delegate(auth.context(args.idempotency_key)?);
                let id = match args.reply_to {
                    Some(target) => {
                        endpoint
                            .reply(args.space, thread, target, args.text, args.automatic)
                            .await?
                    }
                    None => endpoint.send_text(args.space, thread, args.text).await?,
                };
                self.broker.wait_accepted(id, RESPONSE_WAIT).await?;
                self.broker.register_endpoint_state().await?;
                value(dto::SendResult {
                    idempotency_key: Some(args.idempotency_key),
                    message: self.endpoint.sent_ref(id).await?,
                    requested: WakeLevel::None,
                    granted: WakeLevel::None,
                    wake_outcome: None,
                })
            }
            api::Request::Inbox(args) | api::Request::InboxWatch(args) => {
                let page = self.inbox(auth, args).await?;
                value(page)
            }
            api::Request::SecretUse(args) => {
                use rtk_sdk::secret_driver::bound;
                let space = args.space;
                let digest = auth.credential_digest();
                let request =
                    bound::gateway_request(digest, registration.principal, space, args.request)?;
                let runner = rtk_sdk::EffectRunner::new(self.endpoint.clone());
                let intent = bound::gateway_intent(&args)?;
                self.endpoint
                    .request_submission(space, request, intent)
                    .await?;
                let error = match self.secret_use(auth, args, digest).await {
                    Ok(output) => return Ok(output),
                    Err(error) => error,
                };
                // A competing submission may have won since the first check. Never use
                // its record without confirming that we asked for exactly that action.
                if !bound::begun(&runner, space, request).await {
                    return Err(error);
                }
                match self
                    .endpoint
                    .request_submission(space, request, intent)
                    .await
                {
                    Ok(Some(_)) => {}
                    Ok(None) => return Err(error),
                    Err(e) if e.outcome() == Outcome::CasConflict => return Err(e.into()),
                    Err(_) => return Err(Outcome::OutcomeUnknown { reason: None }.into()),
                }
                let (outcome, reason) = bound::recorded(&runner, space, request).await;
                if matches!(outcome, Outcome::OutcomeUnknown { reason: None })
                    && matches!(error.outcome, Outcome::OutcomeUnknown { reason: Some(_) })
                {
                    return Err(Error::new(error.outcome, reason));
                }
                Err(Error::new(outcome, reason))
            }
            api::Request::Claim(args) => {
                if args.space != registration.space {
                    return Err(Outcome::NotFound.into());
                }
                let endpoint = self.endpoint.delegate(auth.context(args.request)?);
                // What it may not see answers like what does not exist (§13.9).
                let info = endpoint
                    .open_request_info(args.space, args.request)
                    .await
                    .map_err(private_error)?;
                if !registration.threads.contains(&info.thread) {
                    return Err(Outcome::NotFound.into());
                }
                let generation = args
                    .generation
                    .or_else(|| info.last_generation.next())
                    .ok_or(Outcome::Fenced)?;
                let id = endpoint
                    .claim_for(
                        args.space,
                        info.thread,
                        args.request,
                        generation,
                        args.lease,
                    )
                    .await?;
                self.broker.wait_accepted(id, RESPONSE_WAIT).await?;
                self.broker.register_endpoint_state().await?;
                let current = endpoint.request_info(args.space, args.request).await?;
                if current.claim.is_none_or(|claim| claim.0 != generation) {
                    return Err(Outcome::Fenced.into());
                }
                value(dto::ClaimResult {
                    request: args.request,
                    executor: registration.principal,
                    generation,
                    expires: current.claim_expires_at.ok_or(Outcome::Fenced)?,
                })
            }
            api::Request::RequestSubmit(args) => {
                if args.space != registration.space || !registration.threads.contains(&args.thread)
                {
                    return Err(Outcome::NotFound.into());
                }
                if args.wake != WakeLevel::None
                    || !args.targets.is_empty()
                    || args.capability_ref.is_some()
                    || args.budget_claim.is_some()
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let endpoint = self.endpoint.delegate(auth.context(args.idempotency_key)?);
                let arguments = self
                    .endpoint
                    .encode_arguments(&args.operation, &args.args)?;
                let (id, request) = endpoint
                    .request(
                        args.request,
                        rtk_sdk::RequestSpec {
                            space: args.space,
                            thread: args.thread,
                            op: args.operation,
                            args: arguments,
                            capability: rtk_sdk::services::proto::CapabilityRef(Vec::new()),
                            deadline: args.deadline,
                            parent: args.parent_request,
                            audience: rtk_sdk::services::proto::Audience::ThreadSubscribers,
                            wake: WakeLevel::None,
                            wake_targets: Default::default(),
                        },
                    )
                    .await?;
                self.broker.wait_accepted(id, RESPONSE_WAIT).await?;
                self.broker.register_endpoint_state().await?;
                value(dto::RequestView {
                    space: args.space,
                    request,
                    state: dto::RequestStateView::Submitted,
                    deadline: args.deadline,
                    result: None,
                    outcome: None,
                    accepted: false,
                    wake: None,
                    waiting: None,
                })
            }
            api::Request::Result(args) => {
                if args.space != registration.space {
                    return Err(Outcome::NotFound.into());
                }
                let idempotency = RequestId::from_bytes(
                    rtk_sdk::services::crypto::sha256(
                        &rtk_sdk::services::codec::to_vec(&(args.result.request, args.generation))
                            .map_err(|_| Error::from(Outcome::Malformed))?,
                    )[..16]
                        .try_into()
                        .map_err(|_| Error::from(Outcome::Malformed))?,
                );
                let endpoint = self.endpoint.delegate(auth.context(idempotency)?);
                let info = endpoint
                    .open_request_info(args.space, args.result.request)
                    .await
                    .map_err(private_error)?;
                self.post_thread(registration, Some(info.thread), args.reply_to)
                    .await?;
                if info
                    .claim
                    .is_none_or(|(generation, _)| generation != args.generation)
                {
                    return Err(Outcome::Fenced.into());
                }
                let output = rtk_sdk::encode_json(&args.result.output)?;
                let id = endpoint
                    .result_at(
                        args.space,
                        info.thread,
                        rtk_sdk::services::proto::ResultPayload {
                            request: args.result.request,
                            status: args.result.status,
                            output,
                            possible_duplicates: 0,
                            output_unavailable: false,
                        },
                        args.generation,
                        args.reply_to,
                    )
                    .await?;
                self.broker.wait_accepted(id, RESPONSE_WAIT).await?;
                self.broker.register_endpoint_state().await?;
                value(dto::RequestView {
                    space: args.space,
                    request: args.result.request,
                    state: dto::RequestStateView::OperationallyClosed,
                    deadline: endpoint
                        .request_info(args.space, args.result.request)
                        .await?
                        .deadline,
                    result: Some(self.endpoint.sent_ref(id).await?),
                    outcome: None,
                    accepted: false,
                    wake: None,
                    waiting: None,
                })
            }
            _ => Err(Outcome::UnsupportedForReachClass.into()),
        }
    }
    /// The thread a delegate posts to: the one it names, the one of the message it answers, or its
    /// only one. A delegate of several threads has to say which.
    async fn post_thread(
        &self,
        registration: &crate::DelegateRegistration,
        named: Option<ThreadId>,
        reply_to: Option<rtk_sdk::services::types::MessageRef>,
    ) -> Result<ThreadId> {
        let answered = match reply_to {
            Some(target) => Some(
                self.endpoint
                    .history_entry(target)
                    .await?
                    .map(|entry| entry.thread)
                    .filter(|thread| registration.threads.contains(thread))
                    .ok_or(Outcome::NotFound)?,
            ),
            None => None,
        };
        let thread = match named.or(answered) {
            Some(thread) => thread,
            None => match registration.threads.first() {
                Some(thread) if registration.threads.len() == 1 => *thread,
                _ => {
                    return Err(Error::new(
                        Outcome::Malformed,
                        "name the thread: this credential covers several",
                    ));
                }
            },
        };
        if !registration.threads.contains(&thread) {
            return Err(Outcome::NotFound.into());
        }
        Ok(thread)
    }
    async fn inbox(&self, auth: &Authenticated, args: dto::InboxRequest) -> Result<dto::InboxPage> {
        self.custodian.conformance().await?;
        if args.wait > DurationMs::from_secs(30) {
            return Err(Outcome::Malformed.into());
        }
        let registration = &auth.registration;
        if args.page.space.is_some_and(|s| s != registration.space) {
            return Err(Outcome::NotFound.into());
        }
        let mut cursor = self.auth.resume_inbox(auth, &args).await?;
        let limit = (args.page.limit as usize).min(PAGE_SIZE);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(args.wait.as_millis());
        let mut changes = self.endpoint.changes();
        let mut restarted = false;
        loop {
            let endpoint = self.endpoint.delegate(auth.context(random_request())?);
            // Only a decision we actually passed can invalidate the retry order.
            if cursor.changed(&self.endpoint, registration.space).await? {
                cursor.restart();
            }
            let before = cursor.clone();
            let after = cursor.after;
            let page = async |position, count| {
                endpoint
                    .read_page(
                        registration.space,
                        registration.threads.clone(),
                        position,
                        count,
                        args.mentioned,
                        args.replied_to,
                    )
                    .await
            };
            let (references, next) = page(after, limit).await?;
            let mut messages = Vec::new();
            let mut bytes_left = dto::MAX_JSON_BYTES - 4096;
            let recipients = self.disclosure(&registration.services).await?;
            // Rotate a bounded batch. Even a backlog of absent authors leaves a
            // full scan page for new mail. Read-only probes don't wake other polls.
            let (batch, more_batches) = cursor.retries();
            let mut retries = batch.into_iter();
            let mut fresh = references.into_iter();
            while messages.len() < limit {
                let prior_retry = cursor.tried;
                let reference = if let Some(seq) = retries.next() {
                    cursor.tried = seq;
                    let (held, _) = page(Seq(seq.0 - 1), 1).await?;
                    let Some(reference) = held.into_iter().find(|r| r.seq == seq) else {
                        cursor.remove(seq);
                        continue;
                    };
                    reference
                } else if let Some(reference) = fresh.next() {
                    reference
                } else {
                    cursor.after = next;
                    break;
                };
                // Probing waits without a write lets long polls sleep.
                if reference.seq <= after
                    && let Some(wait) = self.endpoint.waiting_consent(reference).await?
                {
                    cursor.skip(wait);
                    continue;
                }
                let mut read = endpoint.prepare_read(reference, recipients.clone()).await;
                if matches!(&read, Err(e) if e.outcome() == Outcome::PolicyStaleSyncRequired) {
                    if let Some(wait) = self.endpoint.waiting_consent(reference).await? {
                        cursor.skip(wait);
                        if reference.seq > after {
                            cursor.hold(reference.seq);
                        }
                        continue;
                    }
                    // Nobody is waited for, or the renewal came just now.
                    read = endpoint.prepare_read(reference, recipients.clone()).await;
                }
                match read {
                    Ok(read) => {
                        let view = read.view;
                        let size = serde_json::to_vec(&view)
                            .map_err(|_| Error::from(Outcome::Malformed))?
                            .len()
                            + 1;
                        if size > bytes_left {
                            cursor.tried = prior_retry;
                            if messages.is_empty() {
                                return Err(Outcome::Overloaded.into());
                            }
                            break;
                        }
                        bytes_left -= size;
                        messages.push(view);
                    }
                    Err(e)
                        if matches!(
                            e.outcome(),
                            Outcome::TargetBurned
                                | Outcome::NotVisible
                                | Outcome::DeclinedByRecipientPolicy
                                | Outcome::PolicyStaleSyncRequired
                        ) => {}
                    Err(e) => return Err(e.into()),
                }
                cursor.remove(reference.seq);
                cursor.after = cursor.after.max(reference.seq);
            }
            // A renewal between two probes can otherwise release the tail of
            // a batch before its head. No part of this page has gone on the wire.
            if cursor.changed(&self.endpoint, registration.space).await? {
                if restarted {
                    return Err(Outcome::PolicyInputStale.into());
                }
                restarted = true;
                cursor = before;
                cursor.restart();
                continue;
            }
            if !messages.is_empty()
                || cursor.after > after
                || args.wait == DurationMs::ZERO
                || tokio::time::Instant::now() >= deadline
            {
                return Ok(dto::InboxPage {
                    admission_notice: None,
                    messages,
                    next_cursor: Some(self.auth.save_inbox(auth, &args, cursor).await?),
                });
            }
            // A new message and a renewal both wake the poll. With more than
            // one batch, revisit the next batch even without a fresh notification.
            let wake = if more_batches {
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(250))
            } else {
                deadline
            };
            let _ = tokio::time::timeout_at(wake, changes.changed()).await;
        }
    }
    async fn stream(
        self: Arc<Self>,
        auth: Authenticated,
        args: dto::InboxRequest,
    ) -> Result<Response<Body>> {
        if args.wait > DurationMs::from_secs(30) {
            return Err(Outcome::Malformed.into());
        }
        struct State {
            gateway: Arc<Gateway>,
            auth: Authenticated,
            args: dto::InboxRequest,
            deadline: tokio::time::Instant,
            end: bool,
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(args.wait.as_millis());
        let state = State {
            gateway: self,
            auth,
            args,
            deadline,
            end: false,
        };
        let stream = futures::stream::unfold(Some(state), |state| async move {
            let mut state = state?;
            if state.end {
                return Some((
                    Ok::<_, Infallible>(hyper::body::Frame::data(Bytes::from_static(
                        api::SSE_END.as_bytes(),
                    ))),
                    None,
                ));
            }
            let mut args = state.args.clone();
            args.wait = DurationMs::from_millis(
                state
                    .deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .as_millis()
                    .min(30_000) as u64,
            );
            let result = state.gateway.inbox(&state.auth, args).await;
            if let Ok(page) = &result {
                state.args.page.cursor = page.next_cursor.clone();
            } else {
                state.end = true;
            }
            state.end |= tokio::time::Instant::now() >= state.deadline;
            let output = operation_response(OperationId::InboxWatch, result.and_then(value));
            let frame = hyper::body::Frame::data(Bytes::from(format!(
                "event: response\ndata: {output}\n\n"
            )));
            Some((Ok(frame), Some(state)))
        });
        let mut response = Response::new(StreamBody::new(stream).boxed_unsync());
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/event-stream"),
        );
        Ok(response)
    }
    async fn mcp(&self, auth: Authenticated, bytes: &[u8]) -> Result<Response<Body>> {
        let message = parse_rpc(bytes)?;
        let id = message
            .get("id")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let result = match message["method"].as_str() {
            Some("initialize") => {
                serde_json::json!({"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"rtk-gateway","evidence":rtk_sdk::services::env::evidence_reference(),"version":env!("CARGO_PKG_VERSION")}})
            }
            Some("ping") => serde_json::json!({}),
            Some("notifications/initialized") => {
                return Ok(response(202, "application/json", Vec::new()));
            }
            Some("tools/list") => {
                let mut offered: Vec<_> =
                    OPERATIONS.iter().map(|id| id.spec().mcp_name()).collect();
                if !auth.registration.gifts.is_empty() {
                    offered.push(OperationId::SecretUse.spec().mcp_name());
                }
                let tools: Vec<_> = api::mcp_tools()
                    .into_iter()
                    .filter(|tool| {
                        offered.contains(&tool.name)
                            && auth
                                .scopes
                                .as_ref()
                                .is_none_or(|scopes| scopes.contains(&tool.name))
                    })
                    .collect();
                serde_json::json!({"tools":tools})
            }
            Some("tools/call") => {
                let name = message["params"]["name"]
                    .as_str()
                    .ok_or(Outcome::Malformed)?;
                let spec = api::operation_for_tool(name).map_err(|e| {
                    Error::new(
                        e.outcome(),
                        "no such tool. tools/list names those there are",
                    )
                })?;
                if let (Some(oauth), Some(scopes)) = (&self.oauth, &auth.scopes)
                    && !scopes.contains(name)
                {
                    return Ok(oauth_refusal(oauth, StatusCode::FORBIDDEN, Some(name)));
                }
                let arguments = serde_json::to_vec(&message["params"]["arguments"])
                    .map_err(|_| Error::from(Outcome::Malformed))?;
                let result = operation_response(
                    spec.id,
                    match decode(spec.id, &arguments) {
                        Ok(request) => self.execute(&auth, request).await,
                        Err(error) => Err(error),
                    },
                );
                serde_json::json!({"isError":result["reply"]["status"]=="reported","content":[{"type":"text","text":result.to_string()}],"structuredContent":result})
            }
            _ => {
                return Ok(json_response(
                    200,
                    serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}}),
                ));
            }
        };
        Ok(json_response(
            200,
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":result}),
        ))
    }
    async fn a2a(&self, auth: Authenticated, bytes: &[u8]) -> Result<Response<Body>> {
        let message = parse_rpc(bytes)?;
        let id = message
            .get("id")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        if message["method"] != "message/send" {
            return Ok(json_response(
                200,
                serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}}),
            ));
        }
        let parts = message["params"]["message"]["parts"]
            .as_array()
            .ok_or(Outcome::Malformed)?;
        if parts.len() != 1 || parts[0]["kind"] != "data" {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "A2A requires an explicit typed operation; prose grants no authority",
            ));
        }
        let request = api::Request::from_json(
            &serde_json::to_vec(&parts[0]["data"]).map_err(|_| Error::from(Outcome::Malformed))?,
        )
        .map_err(|e| Error::from(e.outcome()))?;
        let result = operation_response(request.operation(), self.execute(&auth, request).await);
        Ok(json_response(
            200,
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"kind":"message","role":"agent","messageId":random_request(),"parts":[{"kind":"data","data":result}]}}),
        ))
    }
}
fn value<T: serde::Serialize>(v: T) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|_| Outcome::Malformed.into())
}

fn private_error(error: rtk_sdk::SdkError) -> Error {
    match error.outcome() {
        Outcome::NotVisible
        | Outcome::TargetBurned
        | Outcome::DeclinedByRecipientPolicy
        // Its author has published no decision that still counts, which is as good as a no.
        | Outcome::PolicyStaleSyncRequired
        | Outcome::PolicyDenied => Outcome::NotFound.into(),
        _ => error.into(),
    }
}
pub(crate) fn random_request() -> RequestId {
    let mut bytes = [0; 16];
    rtk_sdk::services::crypto::rand_core::RngCore::fill_bytes(
        &mut rtk_sdk::services::crypto::OsRng,
        &mut bytes,
    );
    RequestId::from_bytes(bytes)
}
/// A request's body, bounded in size and time.
async fn read_body(body: Incoming) -> Result<Bytes> {
    read_at_most(body, MAX_BODY).await
}
pub(crate) async fn read_at_most(body: Incoming, limit: usize) -> Result<Bytes> {
    let body = Limited::new(body, limit).collect();
    Ok(tokio::time::timeout(Duration::from_secs(20), body)
        .await
        .map_err(|_| Error::from(Outcome::TimedOut))?
        .map_err(|_| Error::from(Outcome::Malformed))?
        .to_bytes())
}
/// Everything a delegate can ask of this gateway over HTTP.
pub(crate) fn offered() -> impl Iterator<Item = OperationId> {
    OPERATIONS
        .into_iter()
        .chain([OperationId::SecretUse, OperationId::InboxWatch])
}
fn offers(id: OperationId) -> bool {
    offered().any(|offered| offered == id)
}
/// The answer to an OAuth client whose token does not do here.
fn oauth_refusal(
    oauth: &crate::oauth::OAuth,
    status: StatusCode,
    needed: Option<&str>,
) -> Response<Body> {
    let (outcome, reason) = match status {
        StatusCode::SERVICE_UNAVAILABLE => (
            Outcome::TargetUnavailable,
            "the token could not be checked, or this client has no delegate here now. Try again later",
        ),
        StatusCode::FORBIDDEN => (
            Outcome::PolicyDenied,
            "the token does not cover this. Ask its issuer for the scope named in WWW-Authenticate",
        ),
        _ => (
            Outcome::PolicyDenied,
            "sign in at the issuer named in the resource metadata, or send a delegate credential of this gateway",
        ),
    };
    let mut refused = json_response(
        status.as_u16(),
        serde_json::json!({"outcome": outcome, "reason": reason}),
    );
    if status != StatusCode::SERVICE_UNAVAILABLE {
        refused.headers_mut().insert(
            http::header::WWW_AUTHENTICATE,
            oauth.challenge(status, needed),
        );
    }
    refused
}
/// A delegate's arguments, or which of them is wrong and what this operation takes.
fn decode(id: OperationId, arguments: &[u8]) -> Result<api::Request> {
    id.spec()
        .decode_request(arguments)
        .map_err(|error| Error::new(error.outcome(), id.spec().argument_help(arguments)))
}
pub(crate) fn operation_response(
    id: OperationId,
    result: Result<serde_json::Value>,
) -> serde_json::Value {
    let reply = match result {
        Ok(result) => serde_json::json!({"status":"completed","result":result}),
        Err(error) => {
            serde_json::json!({"status":"reported","outcome":error.outcome,"result":null,"proposal_id":error.proposal,"retry_after":if error.outcome==Outcome::Overloaded {Some(DurationMs::from_secs(1))}else{None},"reason":error.reason})
        }
    };
    serde_json::json!({"operation":id,"schema":id.spec().schema_id(),"reply":reply})
}
pub(crate) fn response(status: u16, content_type: &'static str, body: Vec<u8>) -> Response<Body> {
    let mut result = Response::new(Full::new(Bytes::from(body)).boxed_unsync());
    *result.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    result.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(content_type),
    );
    result
}
fn json_response(status: u16, value: serde_json::Value) -> Response<Body> {
    response(status, "application/json", value.to_string().into_bytes())
}
fn secure(mut response: Response<Body>) -> Response<Body> {
    net::tls::insert_hsts(response.headers_mut());
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-robots-tag", "noindex"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ] {
        response.headers_mut().insert(
            http::header::HeaderName::from_static(name),
            http::HeaderValue::from_static(value),
        );
    }
    response
}

/// Bounded JSON-RPC framing shared by the MCP and A2A bindings. Parameters remain untrusted
/// intent and are separately decoded by the rtk-api operation registry.
pub fn parse_rpc(bytes: &[u8]) -> Result<serde_json::Value> {
    if bytes.len() > MAX_BODY {
        return Err(Outcome::Malformed.into());
    }
    api::exact_numbers(bytes).map_err(|e| Error::from(e.outcome()))?;
    let message: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| Error::from(Outcome::Malformed))?;
    if !message.is_object()
        || message["jsonrpc"] != "2.0"
        || message["method"]
            .as_str()
            .is_none_or(|s| s.is_empty() || s.len() > 128)
        || message.get("id").is_some_and(|id| {
            !id.is_null() && !id.is_i64() && id.as_str().is_none_or(|s| s.len() > 256)
        })
    {
        return Err(Outcome::Malformed.into());
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::net::retryable_accept;
    use std::io::ErrorKind;

    #[test]
    fn transient_accept_failures_are_retried() {
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
        ] {
            assert!(retryable_accept(&std::io::Error::from(kind)));
        }
        assert!(!retryable_accept(&std::io::Error::from(
            ErrorKind::InvalidInput
        )));
        #[cfg(unix)]
        for errno in [
            nix::errno::Errno::EPROTO,
            nix::errno::Errno::EMFILE,
            nix::errno::Errno::ENFILE,
            nix::errno::Errno::ENOBUFS,
            nix::errno::Errno::ENOMEM,
        ] {
            assert!(retryable_accept(&std::io::Error::from_raw_os_error(
                errno as i32
            )));
        }
        #[cfg(unix)]
        for errno in [
            nix::errno::Errno::EBADF,
            nix::errno::Errno::EINVAL,
            nix::errno::Errno::ENOTSOCK,
        ] {
            assert!(!retryable_accept(&std::io::Error::from_raw_os_error(
                errno as i32
            )));
        }
    }
}
