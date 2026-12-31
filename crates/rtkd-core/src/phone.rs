//! Telephones in calls (PRD §6.14 "Phone participants join through the phone bridge", §17.6 "Phone:
//! voice", §25 E3): the voice bridge's process between the telephony provider and the bridge
//! member's own participation in the space's call.
//!
//! The bridge serves one telephone, the number its attachment names. Caller ID proves nothing, so a
//! call from that number is turned away and the number is called back: whoever answers holds it.
//! They hear who will listen, and nothing passes in either direction until they press a key. Then
//! the bridge's device joins the call as any member's device does, says in the space whose voice it
//! carries, and exchanges audio with its own media process. The forwarder and the broker see one more
//! participant and no key.
//!
//! What reaches the telephone is what each speaker's own opt-in for this attachment allows, judged
//! again every second. A call that ends, a space that no longer holds, a detached bridge, a lost
//! stream or a stopping daemon all end the same way: audio stops here first, then the device leaves
//! the call while the provider is told to hang up, for as long as it has not.
use crate::{
    Error, Result,
    bridge_callback::{Transport, refused},
    bridge_role::{Assembled, InboundConfig, Role, assemble, outside_broker, registration},
    inbound_https::serve,
    notify_worker::SecretUse,
    ops::DispatchContext,
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures::{SinkExt, StreamExt};
use rtk_api::{OperationId, dto};
use rtk_bridges::{
    bridge::Bridge,
    outbound::Phone,
    registration::Registration,
    transport::Gate,
    voice::{self, Done, Event, Frame, Placed, audio},
};
use rtk_env::log::{Step, note};
use rtk_sdk::calls::{CallCommand, CallSession, CallStanding};
use rtk_types::{DeviceId, HasOutcome, MessageRef, Outcome};
use rtk_webhooks::{
    ingest::{IngestRegistration, VerifiedProfile},
    signing::TrustedKey,
    workers::Workers,
};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::Duration,
};
use tokio::{
    sync::mpsc,
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::derive_accept_key,
        protocol::{CloseFrame, Role as Side, WebSocketConfig, frame::coding::CloseCode},
    },
};
use tokio_util::sync::CancellationToken;

/// How often the attachment, its admission and what is left of an earlier call are looked after.
const TICK: Duration = Duration::from_secs(5);
/// One frame of audio.
const FRAME: Duration = Duration::from_millis(20);
/// How often a running call is judged again: consent, recordings, the call and the attachment.
const WATCH: Duration = Duration::from_secs(1);
/// A telephone rings for 30 seconds; its stream opens when somebody answers.
const RINGS: Duration = Duration::from_secs(45);
/// How long somebody who answered has to press the key.
const ASKED: Duration = Duration::from_secs(45);
/// How long the provider's stream may be silent or gone. It sends a packet every 20 ms, and
/// reconnects within four seconds when it can.
const LOST: Duration = Duration::from_secs(10);
/// How long a call may go without this device's media, at its start too, before the telephone is let
/// go: nobody hears anybody meanwhile.
const UNHEARD: Duration = Duration::from_secs(30);
/// One write to the provider's stream. A peer that takes nothing for this long is lost.
const WRITE: Duration = Duration::from_secs(2);
/// How long a call may go on without a completed look at its rights, consents and recordings.
const UNSEEN: Duration = Duration::from_secs(15);
/// How long it may take until the provider reports that it finished what it was given to say: the
/// greeting, and whatever waits behind it. Whoever does not know after this long that they are
/// recorded is let go, whatever kept it from being said.
const SPOKEN: Duration = Duration::from_secs(45);
/// How far the audio may fall behind the clock before the rest is let go.
const BEHIND: Duration = Duration::from_millis(200);
/// Frames nobody can read before the stream is given up.
const MALFORMED: u32 = 50;
/// How long the last words to the space and the provider may take when the daemon stops.
const FAREWELL: Duration = Duration::from_secs(5);
/// Calls turned away at once, and within a minute. More than these keep ringing until their callers
/// give up: strangers who dial take no more than this of what the provider and the custodian do for
/// the person who is in the call.
const REFUSALS: usize = 2;
const REFUSALS_A_MINUTE: usize = 20;
/// How often in a row the telephone is called back although nobody presses the key, and how long it
/// then stays quiet. Anybody can claim its number and so make it ring.
const VAIN: u32 = 3;
const QUIET: Duration = Duration::from_mins(10);
const JOIN_KEY: char = '1';

type Socket = WebSocketStream<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>;
type Line<G> = Bridge<Arc<Transport<G>>>;

/// What the listener needs to judge what the provider sends, once the endpoint is up.
type Verify =
    Box<dyn Fn(String, String, String) -> futures::future::BoxFuture<'static, bool> + Send + Sync>;
struct Judge {
    registration: Option<IngestRegistration>,
    twilio: Option<Verify>,
    pool: rtk_crypto::ComputePool,
    store: rtk_bridges::store::BridgeStore,
}
/// What the listener and the worker share.
struct Desk {
    judge: RwLock<Option<Arc<Judge>>>,
    key: Option<[u8; 32]>,
    callback: String,
    account: String,
    /// Where the provider opens a call's stream: the callback's own address, over `wss`.
    media: String,
    events: mpsc::Sender<Event>,
    /// Events taken lately, by the provider's ID. It repeats what was not answered in time.
    seen: Mutex<VecDeque<String>>,
    upgrades: tokio_util::task::TaskTracker,
    /// The one stream that is expected, and who takes it.
    expected: Mutex<Option<(String, mpsc::Sender<Socket>)>>,
}
impl Desk {
    fn expect(&self, stream: Option<(String, mpsc::Sender<Socket>)>) {
        *self.expected.lock().unwrap_or_else(PoisonError::into_inner) = stream;
    }
    fn resume(&self) -> Option<String> {
        if self.key.is_some() {
            return None;
        }
        let mut token = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut token);
        let mut expected = self.expected.lock().unwrap_or_else(PoisonError::into_inner);
        let (path, _) = expected.as_mut()?;
        *path = data_encoding::HEXLOWER.encode(&token);
        Some(format!("{}/{path}", self.media))
    }
    fn repeated(&self, id: &str) -> bool {
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.iter().any(|held| held == id)
    }
    fn remember(&self, id: String) {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.push_back(id);
        if seen.len() > 256 {
            seen.pop_front();
        }
    }
}

/// The provider reports a call. It repeats a report that is not answered with success.
async fn report(
    State(desk): State<Arc<Desk>>,
    headers: HeaderMap,
    body: std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let status = checked_report(&desk, headers, body).await;
    if status == StatusCode::OK && desk.key.is_none() {
        // Hold the inbound leg while the bridge checks and dismisses it by SID.
        return (
            [(header::CONTENT_TYPE, "application/xml")],
            "<Response><Pause length=\"10\"/><Hangup/></Response>",
        )
            .into_response();
    }
    status.into_response()
}

fn twilio_signature(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-twilio-signature")?
        .to_str()
        .ok()
        .map(str::to_owned)
}

async fn checked_report(
    desk: &Desk,
    headers: HeaderMap,
    body: std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> StatusCode {
    let Ok(body) = body else {
        return StatusCode::PAYLOAD_TOO_LARGE;
    };
    let judge = desk
        .judge
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let Some(judge) = judge else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let judged = if let Some(registration) = &judge.registration {
        voice::event(
            registration,
            &headers,
            zeroize::Zeroizing::new(body.to_vec()),
            now,
            &judge.pool,
        )
        .await
    } else if let (Some(check), Some(signature)) = (&judge.twilio, twilio_signature(&headers)) {
        let Ok(form) = std::str::from_utf8(&body) else {
            return StatusCode::BAD_REQUEST;
        };
        if !check(desk.callback.clone(), form.to_owned(), signature).await {
            return StatusCode::UNAUTHORIZED;
        }
        voice::twilio_event(form, &desk.account)
    } else {
        return StatusCode::UNAUTHORIZED;
    };
    match judged {
        Ok((id, event)) => {
            if event == Event::Other || desk.repeated(&id) {
                return StatusCode::OK;
            }
            if let Event::Answered { leg } = &event
                && let Err(error) = voice::answered(&judge.store, leg).await
            {
                note!(
                    Warn,
                    Step::Media,
                    "an answered telephone is not on record",
                    outcome = error.0
                );
                return StatusCode::SERVICE_UNAVAILABLE;
            }
            if desk.events.try_send(event).is_err() {
                return StatusCode::SERVICE_UNAVAILABLE;
            }
            desk.remember(id);
            StatusCode::OK
        }
        Err(error) => {
            note!(
                Refused,
                Step::Media,
                "telephone report failed validation",
                outcome = error.0
            );
            match error.0 {
                Outcome::Malformed => StatusCode::BAD_REQUEST,
                Outcome::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::UNAUTHORIZED,
            }
        }
    }
}

/// The provider opens the audio stream of a call. Only the one that is expected is taken, and only
/// from the provider: a refusal in the `4xx` range also tells it not to try again.
async fn stream(
    State(desk): State<Arc<Desk>>,
    Path(token): Path<String>,
    mut request: Request,
) -> Response {
    let judge = desk
        .judge
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let Some(judge) = judge else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let url = format!("{}/{token}", desk.media);
    let signed_headers = request.headers().clone();
    if let Some(key) = desk.key {
        let Ok(check) = judge
            .pool
            .submit(move || voice::authentic_stream(&key, &signed_headers, &url, now))
        else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        match check.await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return StatusCode::UNAUTHORIZED.into_response(),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    } else if let (Some(check), Some(signature)) =
        (&judge.twilio, twilio_signature(&signed_headers))
    {
        if !check(
            url.replacen("wss://", "https://", 1),
            String::new(),
            signature,
        )
        .await
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    } else {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let headers = request.headers();
    let taker = desk
        .expected
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|(expected, _)| {
            rtk_crypto::sha256(expected.as_bytes()) == rtk_crypto::sha256(token.as_bytes())
        })
        .map(|(_, taker)| taker.clone());
    let Some(taker) = taker else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let named = |name: header::HeaderName, value: &str| {
        headers
            .get(name)
            .and_then(|held| held.to_str().ok())
            .is_some_and(|held| held.eq_ignore_ascii_case(value))
    };
    let accept = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .map(|key| derive_accept_key(key.as_bytes()))
        .and_then(|accept| HeaderValue::from_str(&accept).ok());
    let (true, true, Some(accept)) = (
        named(header::UPGRADE, "websocket"),
        named(header::SEC_WEBSOCKET_VERSION, "13"),
        accept,
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // Reserve the call's single waiting slot before starting the handshake.
    let Ok(slot) = taker.try_reserve_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    // Each TwiML Connect carries its own random path. A captured signed
    // handshake cannot displace the socket or acknowledge another prompt.
    if desk.key.is_none() {
        let mut expected = desk.expected.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((current, _)) = expected.as_mut() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if current != &token {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        current.clear();
    }
    let upgrade = hyper::upgrade::on(&mut request);
    desk.upgrades.spawn(async move {
        let Ok(Ok(upgraded)) = timeout(WRITE, upgrade).await else {
            return;
        };
        let config = WebSocketConfig::default()
            .max_message_size(Some(voice::MAX_FRAME))
            .max_frame_size(Some(voice::MAX_FRAME))
            .max_write_buffer_size(256 * 1024);
        let socket = WebSocketStream::from_raw_socket(
            hyper_util::rt::TokioIo::new(upgraded),
            Side::Server,
            Some(config),
        )
        .await;
        slot.send(socket);
    });
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    response
}

struct Listener {
    tls: Arc<RwLock<Arc<tokio_rustls::rustls::ServerConfig>>>,
    task: tokio::task::JoinHandle<Result<()>>,
}
impl Listener {
    async fn start(
        inbound: &InboundConfig,
        desk: Arc<Desk>,
        stop: CancellationToken,
    ) -> Result<Self> {
        let path = inbound.path()?;
        let tls = Arc::new(RwLock::new(inbound.listener.tls()?));
        let listener = tokio::net::TcpListener::bind(inbound.listener.listen).await?;
        let router = Router::new()
            .route(&path, post(report))
            .route(&format!("{path}/media/{{token}}"), get(stream))
            .layer(DefaultBodyLimit::max(rtk_bridges::ingest::MAX_EVENT))
            .with_state(desk);
        let current = tls.clone();
        let task = tokio::spawn(serve(
            listener,
            move || {
                current
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            },
            router,
            stop,
        ));
        Ok(Self { tls, task })
    }
}

/// Serve `role`, the voice bridge, until `stop`.
pub(crate) async fn run<G: Gate + 'static>(
    context: Arc<DispatchContext>,
    uses: Arc<SecretUse<G>>,
    workers: Workers,
    role: Role,
    stop: CancellationToken,
) {
    let (events, mut reported) = mpsc::channel(16);
    let desk = match desk(&role, events) {
        Ok(desk) => Arc::new(desk),
        Err(error) => {
            note!(
                Error,
                Step::Media,
                "voice bridge provisioning",
                outcome = error.outcome()
            );
            return;
        }
    };
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut listener: Option<Listener> = None;
    let mut serving: Option<Serving<G>> = None;
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = ticker.tick() => {
                if let Some(inbound) = &role.config.inbound {
                    if listener.as_ref().is_none_or(|listener| listener.task.is_finished()) {
                        match Listener::start(inbound, desk.clone(), stop.child_token()).await {
                            Ok(started) => listener = Some(started),
                            Err(error) => note!(Error, Step::Media, "voice bridge listener", outcome = error.outcome()),
                        }
                    } else if let (Some(listener), Ok(tls)) = (&listener, inbound.listener.tls()) {
                        // A renewed certificate; one that cannot be read leaves the last in place.
                        *listener.tls.write().unwrap_or_else(PoisonError::into_inner) = tls;
                    }
                }
                look(&context, &uses, &workers, &role, &desk, &mut serving).await;
            }
            Some(event) = reported.recv() => {
                // The space may have attached the bridge since the last look.
                if serving.as_ref().is_none_or(|serving| serving.registration.is_none()) {
                    look(&context, &uses, &workers, &role, &desk, &mut serving).await;
                }
                if let Some(serving) = &mut serving {
                    serving.take(&context, &role, &desk, event).await;
                }
            }
        }
    }
    if let Some(call) = serving.and_then(|serving| serving.call) {
        call.stop.cancel();
        // What it could not finish is on record for the next start.
        let limit = FAREWELL * 2;
        let started = Instant::now();
        let result = timeout(limit, call.task).await;
        note!(
            Wait,
            Step::Media,
            "telephone task shutdown",
            limit = limit,
            elapsed = started.elapsed(),
            timed_out = result.is_err(),
            joined = matches!(result, Ok(Ok(_)))
        );
    }
    if let Some(listener) = listener {
        let _ = listener.task.await;
    }
    desk.upgrades.close();
    desk.upgrades.wait().await;
}

/// Take the bridge as it is now into `serving`, and end what an earlier call left behind.
async fn look<G: Gate + 'static>(
    context: &Arc<DispatchContext>,
    uses: &Arc<SecretUse<G>>,
    workers: &Workers,
    role: &Role,
    desk: &Desk,
    serving: &mut Option<Serving<G>>,
) {
    let (assembled, registration) = match attend(context, uses, workers, role, desk).await {
        Ok(attended) => attended,
        // No endpoint, broker or credential yet is the normal state of a starting bridge.
        Err(error) => {
            note!(
                Debug,
                Step::Media,
                "voice bridge round skipped",
                outcome = error.outcome()
            );
            return;
        }
    };
    if !serving.as_ref().is_some_and(Serving::busy)
        && let Err(error) = settle(&assembled).await
    {
        note!(
            Debug,
            Step::Media,
            "an earlier telephone call is still to be ended",
            outcome = error.outcome()
        );
    }
    match serving {
        Some(serving) => {
            serving.assembled = assembled;
            serving.registration = registration;
        }
        None => {
            *serving = Some(Serving {
                assembled,
                registration,
                call: None,
                refusals: JoinSet::new(),
                refused: VecDeque::new(),
                vain: 0,
                quiet: None,
            });
        }
    }
}

fn desk(role: &Role, events: mpsc::Sender<Event>) -> Result<Desk> {
    let inbound = role
        .config
        .inbound
        .as_ref()
        .ok_or_else(|| Error::malformed("bridge inbound provisioning"))?;
    let number = role.config.target.strip_prefix('+').unwrap_or_default();
    if !(7..=15).contains(&number.len()) || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::malformed("the telephone's number (target)"));
    }
    let key = inbound
        .public_key
        .as_deref()
        .map(crate::bridge_role::telnyx_key)
        .transpose()?;
    let address = inbound
        .url
        .strip_prefix("https://")
        .ok_or_else(|| Error::malformed("bridge callback URL"))?;
    Ok(Desk {
        judge: RwLock::new(None),
        key,
        callback: inbound.url.clone(),
        account: role.config.workspace.clone(),
        media: format!("wss://{address}/media"),
        events,
        seen: Mutex::default(),
        upgrades: tokio_util::task::TaskTracker::new(),
        expected: Mutex::default(),
    })
}

/// One look after the attachment: answer admission, adopt what was announced, notice a detachment.
/// Returns the bridge as it is now, with its live attachment.
async fn attend<G: Gate + 'static>(
    context: &Arc<DispatchContext>,
    uses: &Arc<SecretUse<G>>,
    workers: &Workers,
    role: &Role,
    desk: &Desk,
) -> Result<(Assembled<G>, Option<Registration>)> {
    let assembled = assemble(context, uses, workers, role).await?;
    let bridge = &assembled.bridge;
    for space in &role.config.spaces {
        if let Err(error) = bridge.serve_handoffs(space).await {
            note!(
                Warn,
                Step::Media,
                "bridge handoff failed",
                space = space.id,
                outcome = error.0
            );
        }
    }
    if let Err(error) = bridge.adopt().await {
        note!(
            Warn,
            Step::Media,
            "bridge adoption failed",
            outcome = error.0
        );
    }
    let mut live = None;
    for id in bridge.attachments().await.map_err(refused)? {
        let Ok(registration) = bridge.registration(id).await else {
            continue;
        };
        if let Err(error) = bridge.sync(&registration).await {
            note!(
                Debug,
                Step::Media,
                "attachment not checked",
                outcome = error.0
            );
        }
        // One in a space the operator no longer names is not served, though it still stands.
        let space = registration.config().space;
        let named = role.config.spaces.iter().any(|served| served.id == space);
        if named && bridge.serving(&registration).await {
            live = Some(registration);
        }
    }
    let judging = desk
        .judge
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some();
    if !judging {
        let inbound = role
            .config
            .inbound
            .as_ref()
            .ok_or_else(|| Error::malformed("bridge inbound provisioning"))?;
        outside_broker(&assembled.runtime, inbound).await?;
        let (registration, twilio): (_, Option<Verify>) = if let Some(key) = desk.key {
            (
                Some(registration(
                    &assembled.runtime,
                    &assembled
                        .runtime
                        .endpoint()
                        .security_bounds()
                        .await
                        .map_err(crate::ops::domain)?,
                    role,
                    inbound,
                    VerifiedProfile::telnyx(format!("voice/{}", role.config.workspace)),
                    TrustedKey::Ed25519(
                        rtk_webhooks::Ed25519VerifyingKey::from_bytes(&key).map_err(refused)?,
                    ),
                )?),
                None,
            )
        } else {
            let handle = role.credential(context)?;
            let verify =
                Arc::new(crate::bridge_role::through(context, uses, handle, "verify").await?);
            (
                None,
                Some(Box::new(move |url, form, signature| {
                    let verify = verify.clone();
                    Box::pin(async move {
                        let request = rtk_custodian::adapter::platform::Request::VerifyTwilio {
                            url,
                            form,
                            signature,
                        };
                        verify.verdict(handle, request).await.unwrap_or(false)
                    })
                })),
            )
        };
        let judge = Judge {
            registration,
            twilio,
            pool: rtk_crypto::ComputePool::new(
                std::num::NonZeroUsize::MIN,
                std::num::NonZeroUsize::MIN.saturating_add(31),
            )
            .map_err(refused)?,
            store: assembled.store.clone(),
        };
        *desk.judge.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(judge));
    }
    Ok((assembled, live))
}

/// Hang up the leg a call that is over left behind. One the provider never named stays on record: if
/// somebody answers it, the provider's report names it.
async fn settle<G: Gate + 'static>(assembled: &Assembled<G>) -> Result<()> {
    let bridge = &assembled.bridge;
    let Some(left) = bridge.placed().await.map_err(refused)? else {
        return Ok(());
    };
    let Some(leg) = left.leg else {
        return Ok(());
    };
    let registration = bridge
        .registration(left.registration)
        .await
        .map_err(refused)?;
    let done = bridge
        .phone(&registration, left.about, Phone::Hangup { leg })
        .await
        .map_err(refused)?;
    if !matches!(done, Done::Taken { .. } | Done::Over) {
        return Err(Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "telephone hangup",
        ));
    }
    bridge.place(None).await.map_err(refused)
}

/// The bridge while it can serve, and the telephone it carries.
struct Serving<G> {
    assembled: Assembled<G>,
    registration: Option<Registration>,
    call: Option<Running>,
    /// Calls being turned away.
    refusals: JoinSet<()>,
    /// When the last ones were.
    refused: VecDeque<Instant>,
    /// How often in a row the telephone rang and nobody joined, and until when it is left alone.
    vain: u32,
    quiet: Option<Instant>,
}
/// What came of a call from the telephone's number.
#[derive(Clone, Copy)]
enum Came {
    /// It was not called back.
    Nothing,
    /// It rang, and nobody pressed the key.
    InVain,
    Joined,
}
struct Running {
    stop: CancellationToken,
    events: mpsc::Sender<Event>,
    task: tokio::task::JoinHandle<Came>,
}
impl<G: Gate + 'static> Serving<G> {
    fn busy(&self) -> bool {
        self.call
            .as_ref()
            .is_some_and(|call| !call.task.is_finished())
    }
    /// Whether the telephone may ring now, by what came of the calls before.
    async fn rings(&mut self) -> bool {
        if let Some(over) = self.call.take_if(|call| call.task.is_finished()) {
            let before = self.vain;
            match over.task.await {
                Ok(Came::Joined) => self.vain = 0,
                Ok(Came::InVain) => {
                    self.vain += 1;
                    if self.vain >= VAIN {
                        note!(
                            Refused,
                            Step::Media,
                            "too many unanswered calls to ring again",
                            attempts = self.vain,
                            limit = VAIN,
                            quiet = QUIET
                        );
                        self.quiet = Some(Instant::now() + QUIET);
                    }
                }
                Ok(Came::Nothing) | Err(_) => {}
            }
            if before != self.vain {
                note!(
                    Change,
                    Step::Media,
                    "consecutive unanswered calls",
                    from = before,
                    to = self.vain
                );
            }
        }
        self.quiet.is_none_or(|until| Instant::now() >= until)
    }
    async fn take(
        &mut self,
        context: &Arc<DispatchContext>,
        role: &Role,
        desk: &Arc<Desk>,
        event: Event,
    ) {
        while self.refusals.try_join_next().is_some() {}
        let Some(registration) = self.registration.clone() else {
            return;
        };
        let bridge = self.assembled.bridge.clone();
        let runtime = self.assembled.runtime.clone();
        let free = !self.busy() && self.rings().await;
        match event {
            // One telephone, once: any other caller is turned away beside the call that runs.
            Event::Incoming(incoming) if !free || role.config.target != incoming.from => {
                self.refused
                    .retain(|at| at.elapsed() < Duration::from_mins(1));
                if self.refusals.len() < REFUSALS && self.refused.len() < REFUSALS_A_MINUTE {
                    self.refused.push_back(Instant::now());
                    self.refusals.spawn(async move {
                        let about = nothing(registration.config().space);
                        let leg = incoming.leg;
                        if let Err(error) = bridge
                            .phone(&registration, about, Phone::Reject { leg })
                            .await
                        {
                            note!(
                                Warn,
                                Step::Media,
                                "a caller was not turned away",
                                outcome = error.0
                            );
                        }
                    });
                }
            }
            event if self.busy() => {
                if let Some(call) = &self.call {
                    let _ = call.events.try_send(event);
                }
            }
            Event::Incoming(incoming) => {
                let (events, reported) = mpsc::channel(16);
                let stop = CancellationToken::new();
                let telephone = Telephone {
                    context: context.clone(),
                    runtime,
                    bridge,
                    registration,
                    desk: desk.clone(),
                    operator: spoken(&role.config.operator),
                    caller: format!("voice:{}/{}", role.config.workspace, role.config.target),
                    came: Came::Nothing,
                    speaking: 0,
                    cut: false,
                    events: reported,
                    stop: stop.clone(),
                };
                self.call = Some(Running {
                    stop,
                    events,
                    task: tokio::spawn(telephone.answer(incoming.leg)),
                });
            }
            // Somebody picked up a telephone this daemon rang and then forgot.
            Event::Answered { leg } => {
                let known = matches!(bridge.placed().await, Ok(Some(held)) if held.leg.as_ref() == Some(&leg));
                let left = Placed {
                    registration: registration.config().id,
                    about: nothing(registration.config().space),
                    leg: Some(leg),
                };
                // One leg is on record at a time, and an earlier one is ended first.
                if settle(&self.assembled).await.is_ok()
                    && !known
                    && bridge.place(Some(left)).await.is_ok()
                {
                    let _ = settle(&self.assembled).await;
                }
            }
            Event::Ended { .. } | Event::Spoken { .. } | Event::Other => {}
        }
    }
}

/// A stand-in for "no call": ending a telephone call discloses nothing about any message.
fn nothing(space: rtk_types::SpaceId) -> MessageRef {
    MessageRef {
        space,
        seq: rtk_types::Seq(0),
        header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
    }
}
/// `text` as it can be read aloud: one short line.
fn spoken(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .take(80)
        .collect()
}

/// Why a telephone is let go.
enum End {
    /// The person hung up, or never came.
    Gone,
    /// The call, the space or the attachment no longer carries it.
    Over(Outcome),
}
impl From<Error> for End {
    fn from(error: Error) -> Self {
        Self::Over(error.outcome())
    }
}

/// One telephone, from the ring to the hangup.
struct Telephone<G> {
    context: Arc<DispatchContext>,
    runtime: Arc<crate::endpoint::EndpointRuntime>,
    bridge: Arc<Line<G>>,
    registration: Registration,
    desk: Arc<Desk>,
    operator: String,
    caller: String,
    came: Came,
    /// How much the provider was given to say and has not reported as over, in the order given.
    speaking: u32,
    /// Whether some of that was cut short.
    cut: bool,
    events: mpsc::Receiver<Event>,
    stop: CancellationToken,
}
impl<G: Gate + 'static> Telephone<G> {
    fn space(&self) -> rtk_types::SpaceId {
        self.registration.config().space
    }
    /// The space's call, while there is one.
    async fn call(&self) -> Result<Option<CallSession>> {
        Ok(self
            .runtime
            .endpoint()
            .call_sessions()
            .await
            .map_err(refused)?
            .into_iter()
            .find(|(space, _)| *space == self.space())
            .and_then(|(_, session)| session.ok())
            .filter(|session| session.call.is_active()))
    }
    async fn driver(&self) -> Result<&crate::calls::CallDriver> {
        self.runtime
            .calls(self.context.config.active_calls()?)
            .await
    }

    /// Turn the ringing call away and, when the space has a call, ring its number back.
    async fn answer(mut self, incoming: String) -> Came {
        let call = self.call().await.ok().flatten();
        let about = call
            .as_ref()
            .map_or_else(|| nothing(self.space()), |call| call.announcement);
        let rejected = self
            .bridge
            .phone(&self.registration, about, Phone::Reject { leg: incoming })
            .await;
        // A call the provider no longer knows is one its caller gave up on, or a report somebody
        // kept and sent again: nobody waits for an answer to it.
        match rejected {
            Ok(Done::Taken { .. }) => {}
            Ok(done) => {
                note!(
                    Info,
                    Step::Media,
                    "a caller did not wait to be turned away",
                    space = self.space(),
                    refused = matches!(done, Done::Refused),
                    unknown = matches!(done, Done::Unknown)
                );
                return Came::Nothing;
            }
            Err(error) => {
                note!(
                    Warn,
                    Step::Media,
                    "a caller was not turned away",
                    outcome = error.0
                );
                return Came::Nothing;
            }
        }
        let Some(call) = call else {
            note!(
                Info,
                Step::Media,
                "a telephone called while its space had no call",
                space = self.space()
            );
            return Came::Nothing;
        };
        // The space decides that this bridge may join its calls; a telephone does not ring for one
        // that would be refused.
        let rights = self
            .runtime
            .endpoint()
            .authority_view(self.space(), self.runtime.principal())
            .await;
        if !rights.is_ok_and(|view| {
            view.rights
                .iter()
                .any(|right| right.as_str() == "call:join")
        }) {
            note!(
                Refused,
                Step::Media,
                "bridge needs call:join to ring the telephone",
                space = self.space(),
                device = self.runtime.device()
            );
            return Came::Nothing;
        }
        // The last leg may still be up: its record is not given to another. One without a name rang
        // for no longer than the provider lets it.
        match self.bridge.placed().await {
            Ok(Some(left)) if left.leg.is_none() => self.forget().await,
            Ok(Some(left)) => self.hang_up(&left).await,
            Ok(None) | Err(_) => {}
        }
        if !matches!(self.bridge.placed().await, Ok(None)) {
            return Came::Nothing;
        }
        let ended = self.carry(call.announcement).await;
        match ended {
            Ok(()) | Err(End::Gone) => note!(
                Info,
                Step::Media,
                "telephone call ended",
                message = call.announcement
            ),
            Err(End::Over(outcome)) => note!(
                Info,
                Step::Media,
                "telephone call let go",
                message = call.announcement,
                outcome
            ),
        }
        self.desk.expect(None);
        self.came
    }

    async fn carry(&mut self, about: MessageRef) -> std::result::Result<(), End> {
        let mut token = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut token);
        let token = data_encoding::HEXLOWER.encode(&token);
        let (taker, sockets) = mpsc::channel(1);
        self.desk.expect(Some((token.clone(), taker)));
        let mut placed = Placed {
            registration: self.registration.config().id,
            about,
            leg: None,
        };
        self.place(&placed).await?;
        let rung = self
            .bridge
            .phone(
                &self.registration,
                about,
                Phone::Ring {
                    stream_url: format!("{}/{token}", self.desk.media),
                },
            )
            .await;
        let rung = match rung {
            Ok(rung) => rung,
            Err(error) => {
                self.forget().await;
                return Err(End::Over(error.0));
            }
        };
        match rung {
            Done::Taken { leg } => {
                placed.leg = leg;
                self.place(&placed).await?;
            }
            Done::Refused | Done::Over => {
                self.forget().await;
                return Err(End::Over(Outcome::TargetUnavailable));
            }
            // It may be ringing. It is not rung again; if somebody answers, the stream says which
            // leg it is.
            Done::Unknown => {}
        }
        self.came = Came::InVain;
        let mut stream = Stream::new(sockets, self.desk.key.is_none());
        let result = self.connected(&mut placed, &mut stream).await;
        // Nothing crosses from here on, whatever the provider and the space still have to be told.
        stream.close().await;
        if rtk_env::failpoint!("phone.farewell").is_err() {
            return result;
        }
        let leave = async {
            if let Ok(driver) = self.driver().await {
                let _ = driver
                    .dispatch(
                        OperationId::CallLeave,
                        rtk_api::Request::CallLeave(dto::CallRequest {
                            announcement: about,
                        }),
                    )
                    .await;
            }
        };
        // Nobody stays on a silent line until the space has answered.
        let farewell = async {
            tokio::join!(leave, self.hang_up(&placed));
        };
        if self.stop.is_cancelled() {
            let _ = timeout(FAREWELL, farewell).await;
        } else {
            farewell.await;
        }
        result
    }
    async fn place(&self, placed: &Placed) -> Result<()> {
        self.bridge
            .place(Some(placed.clone()))
            .await
            .map_err(refused)
    }
    async fn forget(&self) {
        let _ = self.bridge.place(None).await;
    }
    /// End the leg. One the provider could not be told about stays on record and is told again, and
    /// so does one that has no name yet ([`settle`]).
    async fn hang_up(&self, left: &Placed) {
        let Some(leg) = left.leg.clone() else {
            return;
        };
        match self
            .bridge
            .phone(&self.registration, left.about, Phone::Hangup { leg })
            .await
        {
            Ok(Done::Taken { .. } | Done::Over) => self.forget().await,
            Ok(Done::Refused | Done::Unknown) | Err(_) => {}
        }
    }
    /// Say `text` on the telephone. Whether it was said.
    async fn say(&self, placed: &Placed, text: String) -> bool {
        let Some(leg) = placed.leg.clone() else {
            return false;
        };
        matches!(
            self.bridge
                .phone(
                    &self.registration,
                    placed.about,
                    Phone::Say {
                        leg,
                        text,
                        resume: self.desk.resume()
                    }
                )
                .await,
            Ok(Done::Taken { .. })
        )
    }
    /// What the provider reports of this leg while it is served. Another leg somebody picked up was
    /// rung by an earlier life of this daemon.
    fn ended(&mut self, placed: &mut Placed, event: Option<Event>) -> std::result::Result<(), End> {
        match event {
            Some(Event::Ended { leg }) if placed.leg.as_ref() == Some(&leg) => Err(End::Gone),
            Some(Event::Answered { leg }) if placed.leg.is_none() => {
                placed.leg = Some(leg);
                Ok(())
            }
            Some(Event::Spoken { leg, whole }) if placed.leg.as_ref() == Some(&leg) => {
                self.speaking = self.speaking.saturating_sub(1);
                self.cut |= !whole;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn connected(
        &mut self,
        placed: &mut Placed,
        stream: &mut Stream,
    ) -> std::result::Result<(), End> {
        // Somebody answers. The provider may open the stream while it still rings, and speaks to
        // nobody before the answer.
        let deadline = Instant::now() + RINGS;
        let (mut started, mut answered) = (false, false);
        while !(started && answered) {
            tokio::select! {
                _ = self.stop.cancelled() => return Err(End::Over(Outcome::TargetUnavailable)),
                _ = tokio::time::sleep_until(deadline) => return Err(End::Gone),
                event = self.events.recv() => {
                    answered |= matches!(&event, Some(Event::Answered { leg })
                        if placed.leg.as_ref().is_none_or(|held| held == leg));
                    self.ended(placed, event)?;
                }
                frame = stream.next() => match frame {
                    Ok(Frame::Started { leg }) => {
                        if placed.leg.as_ref().is_some_and(|held| *held != leg) {
                            return Err(End::Over(Outcome::TargetMismatch));
                        }
                        placed.leg = Some(leg);
                        started = true;
                        answered |= stream.twilio;
                    }
                    Ok(_) => {}
                    Err(end) => return Err(end),
                },
            }
        }
        stream.answered();
        self.place(placed).await?;
        // They are told what this telephone lets others hear, and choose.
        let greeting = format!(
            "This is a call in a Ratatoskr space, through a bridge operated by {}. The bridge, {} and the telephone carriers hear everything said in it. To join, press 1.",
            self.operator,
            if stream.twilio { "Twilio" } else { "Telnyx" }
        );
        self.speaking += 1;
        if !self.say(placed, greeting).await {
            return Err(End::Over(Outcome::TargetUnavailable));
        }
        let deadline = Instant::now() + ASKED;
        loop {
            tokio::select! {
                _ = self.stop.cancelled() => return Err(End::Over(Outcome::TargetUnavailable)),
                _ = tokio::time::sleep_until(deadline) => return Err(End::Gone),
                event = self.events.recv() => self.ended(placed, event)?,
                frame = stream.next() => match frame {
                    Ok(Frame::Started {leg}) if stream.twilio => {
                        if placed.leg.as_ref() != Some(&leg) { return Err(End::Over(Outcome::TargetMismatch)); }
                        self.speaking = 0;
                    }
                    Ok(Frame::Key(JOIN_KEY)) if !stream.twilio || self.speaking == 0 => break,
                    Ok(_) => {}
                    Err(end) => return Err(end),
                },
            }
        }
        self.came = Came::Joined;
        self.join(placed.about).await?;
        self.talk(placed, stream).await
    }

    /// Join the call as this device, and say whose voice it will carry before it carries any.
    async fn join(&self, announcement: MessageRef) -> std::result::Result<(), End> {
        let joined = self
            .driver()
            .await?
            .dispatch(
                OperationId::CallJoin,
                rtk_api::Request::CallJoin(dto::CallRequest { announcement }),
            )
            .await?;
        if joined["reply"]["status"] != "completed" {
            let outcome = joined["reply"]["outcome"]
                .as_str()
                .and_then(|outcome| outcome.parse().ok())
                .unwrap_or(Outcome::Failed);
            return Err(End::Over(outcome));
        }
        let endpoint = self.runtime.endpoint();
        let session = endpoint.call_session(announcement).await.map_err(refused)?;
        let told = endpoint
            .call_command(
                announcement.space,
                session.thread,
                CallCommand::Phone {
                    announcement,
                    caller: self.caller.clone(),
                },
            )
            .await
            .map_err(refused)?;
        let client = self.runtime.sequencer().await?;
        client.flush();
        client
            .wait_accepted(told, Duration::from_secs(10))
            .await
            .map_err(refused)?;
        // The space may have refused what the broker took. No voice goes in without its label.
        let mut changes = endpoint.changes();
        let labelled = async {
            loop {
                let session = endpoint.call_session(announcement).await.map_err(refused)?;
                if session.phones.contains_key(&self.runtime.device()) {
                    return Ok(());
                }
                if changes.changed().await.is_err() {
                    return Err(End::Over(Outcome::TargetUnavailable));
                }
            }
        };
        timeout(Duration::from_secs(10), labelled)
            .await
            .unwrap_or(Err(End::Over(Outcome::PolicyDenied)))
    }

    /// Exchange audio until something ends it.
    async fn talk(
        &mut self,
        placed: &mut Placed,
        stream: &mut Stream,
    ) -> std::result::Result<(), End> {
        let announcement = placed.about;
        let mut from = audio::FromPhone::default();
        let mut to = audio::ToPhone::<DeviceId>::default();
        let mut watch = Watch::default();
        watch.sees(self.look(announcement).await?);
        let (mut heard_at, mut seen_at) = (Instant::now(), Instant::now());
        // What was handed to the call is played at the clock's pace: until when it lasts.
        let mut supplied = Instant::now();
        let mut ticker = tokio::time::interval(FRAME);
        let mut watcher = tokio::time::interval(WATCH);
        watcher.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The exchange with the call and the look at it take as long as they take. They run beside
        // the clock, one of each at a time, so that no voice waits for them.
        let mut exchange: Option<Beside<Result<Vec<rtk_calls::audio::ReceivedAudio>>>> = None;
        let mut looking: Option<Beside<std::result::Result<Seen, End>>> = None;
        // What the person is being told, one thing at a time: until the provider took it, and from
        // when until it was heard to its end.
        let mut saying: Option<(Notice, Beside<rtk_bridges::Result<Done>>)> = None;
        let mut spoken: Option<(Notice, Instant)> = None;
        // Since when the call has been recorded without the person knowing.
        let mut unwarned: Option<Instant> = None;
        loop {
            if self.speaking == 0
                && let Some((notice, _)) = spoken.take()
                && !std::mem::take(&mut self.cut)
            {
                watch.told(notice);
                // Whatever they said before they knew stays out.
                drop(from.frames(0));
            }
            tokio::select! {
                _ = self.stop.cancelled() => return Err(End::Over(Outcome::TargetUnavailable)),
                event = self.events.recv() => self.ended(placed, event)?,
                said = async { match &mut saying { Some((_, task)) => task.await, None => std::future::pending().await } } => {
                    let Some((notice, _)) = saying.take() else {
                        continue;
                    };
                    match (said, &notice) {
                        (Ok(Ok(Done::Taken { .. })), _) => spoken = Some((notice, Instant::now())),
                        // Nothing was said: it is still to be said.
                        (Ok(Ok(Done::Refused) | Err(_)), _) => {
                            self.speaking = self.speaking.saturating_sub(1);
                        }
                        (Ok(Ok(Done::Over)), _) => return Err(End::Gone),
                        // It may have been said, so it is not said again. Whoever may not know that
                        // they are recorded does not stay in the call.
                        (_, Notice::Recorded(_)) => {
                            return Err(End::Over(Outcome::OutcomeUnknown { reason: None }));
                        }
                        (_, Notice::Withheld(_) | Notice::Blocked(_)) => watch.told(notice),
                    }
                }
                _ = watcher.tick() => {
                    if seen_at.elapsed() > UNSEEN {
                        return Err(End::Over(Outcome::TimedOut));
                    }
                    if watch.recorded == watch.recorded_told {
                        unwarned = None;
                    } else if unwarned.get_or_insert_with(Instant::now).elapsed() > SPOKEN {
                        return Err(End::Over(Outcome::TimedOut));
                    }
                    let late = spoken.take_if(|(notice, since)| {
                        !matches!(notice, Notice::Recorded(_)) && since.elapsed() > SPOKEN
                    });
                    if let Some((notice, _)) = late {
                        watch.told(notice);
                    }
                    if looking.is_none() {
                        let telephone = self.view();
                        looking = Some(Beside::start(async move { telephone.look(announcement).await }));
                    }
                }
                seen = done(&mut looking) => {
                    looking = None;
                    watch.sees(seen.map_err(|_| End::Over(Outcome::Failed))??);
                    seen_at = Instant::now();
                    to.retain(|speaker| watch.audible.contains(speaker));
                    if saying.is_none() && spoken.is_none() && let Some(notice) = watch.untold() {
                        self.speaking += 1;
                        let (bridge, registration) = (self.bridge.clone(), self.registration.clone());
                        let leg = placed.leg.clone().unwrap_or_default();
                        let text = notice.text();
                        let resume = self.desk.resume();
                        saying = Some((notice, Beside::start(async move {
                            rtk_env::failpoint!("phone.say")
                                .map_err(|_| rtk_bridges::Error(Outcome::TargetUnavailable))?;
                            bridge.phone(&registration, announcement, Phone::Say { leg, text, resume }).await
                        })));
                    }
                }
                heard = done(&mut exchange) => {
                    exchange = None;
                    match heard.map_err(|_| End::Over(Outcome::Failed))? {
                        Ok(frames) => {
                            heard_at = Instant::now();
                            for frame in frames {
                                if watch.audible.contains(&frame.sender) {
                                    to.push(frame.sender, frame.pcm.samples().to_vec());
                                }
                            }
                        }
                        // The media may be on its way back: a new epoch, or a new forwarder leg.
                        Err(error) if heard_at.elapsed() < UNHEARD => {
                            note!(Debug, Step::Media, "no call audio for the telephone", outcome = error.outcome());
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                due = ticker.tick() => {
                    // A host that fell behind does not play its backlog.
                    if due.elapsed() > BEHIND {
                        ticker.reset();
                    }
                    if exchange.is_none() {
                        let now = Instant::now();
                        supplied = supplied.max(now);
                        let ahead = (supplied - now).as_millis() / FRAME.as_millis();
                        let room = audio::HELD.saturating_sub(ahead as usize);
                        let voice: Vec<_> = from
                            .frames(room)
                            .into_iter()
                            .filter_map(|samples| rtk_calls::audio::PcmFrame::new(samples).ok())
                            .collect();
                        supplied += FRAME * voice.len() as u32;
                        let (runtime, calls) = (self.runtime.clone(), self.context.config.active_calls()?);
                        let told = watch.recorded_told.clone();
                        exchange = Some(Beside::start(async move {
                            let driver = runtime.calls(calls).await?;
                            let (_, frames) = driver.voice(announcement, voice, told).await?;
                            Ok(frames)
                        }));
                    }
                    stream.play(to.frame()).await;
                }
                frame = stream.next() => match frame? {
                    // The provider numbers on across a new connection of the same leg.
                    Frame::Audio { chunk, payload } => from.push(chunk, payload),
                    Frame::Started { leg } => {
                        if placed.leg.as_ref() != Some(&leg) { return Err(End::Over(Outcome::TargetMismatch)); }
                        if stream.twilio {
                            // Only the signed, single-use stream after Say acknowledges it.
                            self.speaking = 0;
                            from = audio::FromPhone::default();
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    fn view(&self) -> View<G> {
        View {
            runtime: self.runtime.clone(),
            bridge: self.bridge.clone(),
            registration: self.registration.clone(),
        }
    }
    async fn look(&self, announcement: MessageRef) -> std::result::Result<Seen, End> {
        self.view().look(announcement).await
    }
}

/// What it takes to judge a running call.
struct View<G> {
    runtime: Arc<crate::endpoint::EndpointRuntime>,
    bridge: Arc<Line<G>>,
    registration: Registration,
}
impl<G: Gate + 'static> View<G> {
    /// What a running call has come to: whether it still carries this telephone, who may be heard on
    /// it, and what the person must be told.
    async fn look(&self, announcement: MessageRef) -> std::result::Result<Seen, End> {
        let endpoint = self.runtime.endpoint();
        // The attachment, the right it came from and this device's own right to be in the call are
        // asked for again while it runs, not only when it began.
        if !self.bridge.serving(&self.registration).await {
            return Err(End::Over(Outcome::PolicyDenied));
        }
        let session = endpoint.call_session(announcement).await.map_err(refused)?;
        if !session.call.is_active()
            || !session
                .call
                .participants()
                .contains_key(&self.runtime.device())
        {
            return Err(End::Over(Outcome::TargetUnavailable));
        }
        // Left and joined again by somebody else at this daemon: the voice has no label any more.
        if !session.phones.contains_key(&self.runtime.device()) {
            return Err(End::Over(Outcome::PolicyDenied));
        }
        let blocked = match endpoint
            .call_standing(announcement)
            .await
            .map_err(refused)?
        {
            CallStanding::Stopped(outcome) | CallStanding::Out(outcome) => {
                return Err(End::Over(outcome));
            }
            CallStanding::Muted => Some("You are muted. The call cannot hear you."),
            CallStanding::Listening { .. } => {
                Some("The bridge cannot speak in this call. The call cannot hear you.")
            }
            CallStanding::Speaking => None,
        };
        let mut speakers = endpoint
            .call_speakers(announcement)
            .await
            .map_err(refused)?;
        speakers.remove(&self.runtime.device());
        let allowed = self
            .bridge
            .heard_by_phone(&self.registration, speakers.values().copied().collect())
            .await
            .map_err(refused)?;
        Ok(Seen {
            blocked,
            withheld: speakers
                .values()
                .filter(|speaker| !allowed.contains(speaker))
                .collect::<BTreeSet<_>>()
                .len(),
            audible: speakers
                .into_iter()
                .filter(|(_, principal)| allowed.contains(principal))
                .map(|(device, _)| device)
                .collect(),
            recorded: session.recordings,
        })
    }
}

/// Work beside the audio's clock. It ends with the call it belongs to.
struct Beside<T>(tokio::task::JoinHandle<T>);
impl<T: Send + 'static> Beside<T> {
    fn start(work: impl Future<Output = T> + Send + 'static) -> Self {
        Self(tokio::spawn(work))
    }
}
impl<T> Future for Beside<T> {
    type Output = std::result::Result<T, tokio::task::JoinError>;
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}
impl<T> Drop for Beside<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}
/// What `work` came to, once there is any.
async fn done<T>(work: &mut Option<Beside<T>>) -> std::result::Result<T, tokio::task::JoinError> {
    match work {
        Some(work) => work.await,
        None => std::future::pending().await,
    }
}

/// What one look at a running call found.
struct Seen {
    blocked: Option<&'static str>,
    audible: BTreeSet<DeviceId>,
    withheld: usize,
    recorded: crate::calls::Recordings,
}
#[derive(Default)]
struct Watch {
    blocked: Option<&'static str>,
    blocked_told: Option<&'static str>,
    /// Devices whose owners let their voices reach this telephone.
    audible: BTreeSet<DeviceId>,
    /// How many people in the call do not.
    withheld: usize,
    withheld_told: usize,
    recorded: crate::calls::Recordings,
    recorded_told: crate::calls::Recordings,
}
enum Notice {
    Blocked(&'static str),
    Recorded(crate::calls::Recordings),
    Withheld(usize),
}
impl Notice {
    fn text(&self) -> String {
        match self {
            Self::Blocked(text) => (*text).to_owned(),
            Self::Recorded(_) => "This call is being recorded.".into(),
            Self::Withheld(1) => {
                "One person here has not allowed their voice on a telephone. You will not hear them.".into()
            }
            Self::Withheld(count) => format!(
                "{count} people here have not allowed their voices on a telephone. You will not hear them."
            ),
        }
    }
}
impl Watch {
    fn sees(&mut self, seen: Seen) {
        if self.blocked != seen.blocked {
            let could_speak = self.blocked.is_none();
            self.blocked_told = None;
            self.blocked = seen.blocked;
            note!(
                Change,
                Step::Media,
                "telephone speaking permission changed",
                from = could_speak,
                to = self.blocked.is_none()
            );
        }
        self.audible = seen.audible;
        self.withheld = seen.withheld;
        self.recorded = seen.recorded;
        self.recorded_told
            .retain(|device, ledger| self.recorded.get(device) == Some(ledger));
    }
    fn untold(&self) -> Option<Notice> {
        if self.recorded != self.recorded_told {
            Some(Notice::Recorded(self.recorded.clone()))
        } else if self.blocked.is_some() && self.blocked != self.blocked_told {
            self.blocked.map(Notice::Blocked)
        } else {
            (self.withheld > self.withheld_told).then_some(Notice::Withheld(self.withheld))
        }
    }
    fn told(&mut self, notice: Notice) {
        match notice {
            Notice::Blocked(text) => self.blocked_told = Some(text),
            Notice::Recorded(ledgers) => self.recorded_told = ledgers,
            Notice::Withheld(count) => self.withheld_told = count,
        }
    }
}

/// The provider's audio stream of one leg, across the connections that carry it.
struct Stream {
    twilio: bool,
    sid: Option<String>,
    sockets: mpsc::Receiver<Socket>,
    socket: Option<Socket>,
    /// When the provider last said anything.
    alive: Instant,
    malformed: u32,
    /// Whether somebody answered: from then on the stream carries audio all the time.
    answered: bool,
}
impl Stream {
    fn new(sockets: mpsc::Receiver<Socket>, twilio: bool) -> Self {
        Self {
            twilio,
            sid: None,
            sockets,
            socket: None,
            alive: Instant::now(),
            malformed: 0,
            answered: false,
        }
    }
    fn answered(&mut self) {
        self.answered = true;
        self.alive = Instant::now();
    }
    /// The next frame. Cancelling this loses none. A connection that breaks or goes silent is
    /// dropped, and the provider opens another; one that does not come in time ends the call.
    async fn next(&mut self) -> std::result::Result<Frame, End> {
        loop {
            let limit = if self.answered {
                self.alive + LOST
            } else {
                // Nobody has answered yet: the caller's own deadline runs.
                Instant::now() + RINGS
            };
            tokio::select! {
                biased;
                socket = self.sockets.recv() => match socket {
                    Some(socket) => {
                        self.sid = None;
                        self.socket = Some(socket);
                        self.alive = Instant::now();
                    }
                    None => return Err(End::Over(Outcome::TargetUnavailable)),
                },
                message = async {
                    match &mut self.socket {
                        Some(socket) => socket.next().await,
                        None => std::future::pending().await,
                    }
                } => match message {
                    Some(Ok(Message::Text(text))) => {
                        self.alive = Instant::now();
                        let frame = if self.twilio {
                            Frame::twilio(text.as_str(), &mut self.sid)
                        } else { Frame::parse(text.as_str()) };
                        match frame {
                            Ok(Frame::Stopped) if self.twilio => {
                                self.socket = None;
                                self.sid = None;
                            }
                            Ok(Frame::Stopped) => return Err(End::Gone),
                            Ok(frame) => return Ok(frame),
                            Err(error) => {
                                self.malformed += 1;
                                note!(Debug, Step::Media, "unreadable stream frame", outcome = error.0);
                                if self.malformed > MALFORMED {
                                    return Err(End::Over(Outcome::Malformed));
                                }
                            }
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => self.socket = None,
                },
                _ = tokio::time::sleep_until(limit) => {
                    if self.socket.take().is_none() {
                        return Err(End::Over(Outcome::TimedOut));
                    }
                    // Silent for too long: it may still come back on a connection of its own.
                    self.alive = Instant::now();
                }
            }
        }
    }
    async fn play(&mut self, payload: Vec<u8>) {
        let Some(socket) = &mut self.socket else {
            return;
        };
        let message = match (&self.sid, self.twilio) {
            (Some(sid), true) => Frame::twilio_play(sid, &payload),
            (None, true) => return,
            _ => Frame::play(&payload),
        };
        let sent = timeout(WRITE, socket.send(Message::text(message))).await;
        if !matches!(sent, Ok(Ok(()))) {
            self.socket = None;
        }
    }
    /// End the stream for good: the provider does not reopen one that closed normally.
    async fn close(&mut self) {
        self.sockets.close();
        if let Some(mut socket) = self.socket.take() {
            let _ = timeout(
                WRITE,
                socket.close(Some(CloseFrame {
                    code: CloseCode::Normal,
                    reason: "".into(),
                })),
            )
            .await;
        }
    }
}
