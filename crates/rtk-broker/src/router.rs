//! The seams services plug into (architecture §4.3).
//!
//! - **Frames.** The broker's own operations are dispatched by the core; every other frame goes
//!   to the service registered for its `(capability, op)`: `rtk-links` (link creation and
//!   redemption requests), `rtk-webhooks` (webhook registration) and others implement
//!   [`FrameService`] and register with [`crate::BrokerBuilder::service`]. A frame whose
//!   capability the session did not select, or for which nothing is registered, is refused
//!   with `capability-absent`; nothing is substituted (§23.4).
//! - **Link fetches.** `GET` and `POST` on `/l/<id>` from any reader, without a session (§13.4),
//!   go to the [`LinkService`] given to [`crate::BrokerBuilder::links`] (`rtk-links`), in the
//!   links worker pool; the broker owns the URL rules, the response headers, the rate limit
//!   and the uniform not-found.
//! - **Socketless members.** A member that cannot hold a socket gets the frames a WSS session
//!   would carry through a [`FrameSink`] attached with [`crate::Broker::attach_sink`]: the
//!   member delivery webhook (`rtk-webhooks`, §17.3), and bridge posting and notify delivery,
//!   each in its own worker pool.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use rtk_proto::{CapabilitySelection, Frame, LinkEnd, RegistrationKind};
use rtk_types::{CapabilityId, DeviceId, LinkId, RegistrationId, SpaceId};

use crate::context::Caller;
use crate::error::{BrokerError, BrokerResult};
use crate::wire::AuthorityAck;

/// A boxed future the seams return.
pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The supervised org authority serves enrollment, membership and public KT reads (§4.2, §7.6).
pub trait DeviceCodeService: Send + Sync {
    /// Check standing with the issuing authority, including after broker restarts. `None` for a
    /// principal it did not enroll.
    fn active(
        &self,
        principal: rtk_types::PrincipalId,
        device: DeviceId,
    ) -> Pending<'_, BrokerResult<Option<bool>>>;
    /// What the log is to say of `device`'s principal, when the authority enrolled the device and
    /// the log does not list it yet; `None` for a device it does not know.
    fn listing(
        &self,
        principal: rtk_types::PrincipalId,
        device: DeviceId,
    ) -> Pending<'_, BrokerResult<Option<Listing>>>;
    fn exchange(
        &self,
        address: std::net::IpAddr,
        body: Bytes,
    ) -> Pending<'_, BrokerResult<DeviceCodeReply>>;
    /// Hand the authority a page of `principal`'s identity journal (§4.1, §4.6, §12.9): it holds
    /// the principal's devices, codes and controllers to what that says. `None` for a principal it
    /// did not enroll.
    fn follow(
        &self,
        principal: rtk_types::PrincipalId,
        page: JournalPage,
    ) -> Pending<'_, BrokerResult<Option<Followed>>>;
    /// Serve the very log members pinned. An unavailable service must never
    /// switch a reader to the broker's independent local log.
    fn transparency(
        &self,
        _query: TransparencyQuery,
    ) -> Pending<'_, BrokerResult<Option<Vec<u8>>>> {
        Box::pin(async {
            Err(crate::BrokerError::refused(
                rtk_types::Outcome::TargetUnavailable,
            ))
        })
    }
    /// The authority's current head for a signed endpoint feed (§7.6).
    /// Implementations that contact witnesses for public reads can return
    /// the same log head directly from the authority here.
    fn feed_head(&self) -> Pending<'_, Option<rtk_kt::LogHead>> {
        Box::pin(async {
            let bytes = self
                .transparency(TransparencyQuery::Checkpoint)
                .await
                .ok()??;
            let note = rtk_kt::CheckpointNote::from_note(bytes).ok()?;
            Some(note.head().clone())
        })
    }
    /// Whom the authority revoked since `from`, a place in its own journal, and where to go on.
    fn revoked(&self, from: u64) -> Pending<'_, BrokerResult<(u64, Vec<rtk_types::PrincipalId>)>>;
}

/// Public exact-match KT operations on the log of a separate authority (§7.6).
#[derive(serde::Serialize, serde::Deserialize)]
pub enum TransparencyQuery {
    Lookup(rtk_kt::LookupIdentifier),
    Checkpoint,
    Consistency { size: u64, root: [u8; 32] },
}

/// A page of a principal's identity journal, for the authority beside the broker.
#[derive(Clone, Debug, Default)]
pub struct JournalPage {
    /// The position the page follows, and the last one it covers.
    pub after: u64,
    pub through: u64,
    /// The end of the journal. Nothing is judged from a part of it.
    pub head: u64,
    /// The identity events between, with their positions and this broker's times.
    pub entries: Vec<(u64, rtk_types::Timestamp, rtk_proto::AuthorityEvent)>,
}

/// How far the authority has read a principal's identity journal.
pub struct Followed {
    pub through: u64,
    /// What it says of the principal now, once it has read all of it and that was due.
    pub news: Option<News>,
    /// Whether it is on probation (§13.3), by the authority's latest word.
    pub status: Option<rtk_proto::Signed<crate::wire::PrincipalStatus>>,
}

/// What the authority says of a principal whose journal it read.
pub struct News {
    /// The authority's present certificate.
    pub authority: rtk_identity::IdentityAuthorityKeyCertificate,
    /// What KT is to say of the principal.
    pub entry: rtk_kt::KtEntry,
    /// As in [`Listing::recoveries`].
    pub recoveries: Vec<rtk_identity::IdentityRecord>,
    /// Its declarations of the principal's devices (§12.1), for the principal's journal.
    pub declarations: Vec<rtk_identity::IdentityRecord>,
    /// For a principal it revoked: the credential that names its org, and the signed word on which
    /// the members of its spaces remove it (§4.7).
    pub expelled: Vec<Expelled>,
}

/// A revoked principal's credential and the record of its expulsion.
pub type Expelled = (
    rtk_proto::Signed<rtk_proto::PrincipalCredential>,
    rtk_identity::IdentityRecord,
);

/// Only an approved poll or a declaration has a principal to list.
pub struct DeviceCodeReply {
    pub body: zeroize::Zeroizing<Vec<u8>>,
    pub admission: Option<Listing>,
    /// Commit a link enrollment before releasing its credential (§13.5).
    pub status: Option<rtk_proto::Signed<crate::wire::PrincipalStatus>>,
    /// The answer rests on this principal's identity journal, and the authority has not read it to
    /// its present end: hand it over ([`DeviceCodeService::follow`]) and ask again.
    pub unread: Option<rtk_types::PrincipalId>,
}

/// A principal as the org's authority lists it, supplied independently of the device that asks.
pub struct Listing {
    /// The authority's present certificate.
    pub authority: rtk_identity::IdentityAuthorityKeyCertificate,
    /// The device it is about.
    pub device: DeviceId,
    /// What KT is to say of its principal.
    pub entry: rtk_kt::KtEntry,
    /// The announcement of every recovery that admitted one of its devices, journaled before KT
    /// names that device (§4.6).
    pub recoveries: Vec<rtk_identity::IdentityRecord>,
}

/// A deployment's own narrowing of which secret revocations its broker journals (§7.11).
/// Without one, any current member of the space of creation may ask for one, within its rate. The
/// broker cannot know whose secret a handle names, since the policy is sealed: it journals who
/// asked, and each device that holds the secret counts only its creator's word.
pub trait SecretRevocations: Send + Sync {
    fn authorize(
        &self,
        principal: rtk_types::PrincipalId,
        space: SpaceId,
        handle: rtk_types::SecretHandleId,
    ) -> Pending<'_, BrokerResult<()>>;
}

/// The authority journal, for the services the broker hosts (§19 categories 10 and 11): they
/// commit the authority events they own (a link's revocation or expiry, a webhook, bridge or
/// notify registration's removal) journal-first through the sequencer of the space it belongs
/// to, and read what is in force. A commit is durable in the authority journal and applied
/// before it returns, and a restart or restore applies the journal before anything is served,
/// so a service that checks here never serves a revoked link or delivers through a removed
/// registration.
#[derive(Clone)]
pub struct Authority(pub(crate) Arc<dyn AuthorityOps>);

/// One applied authority transition, suitable for a hosted service's durable replay cursor.
#[derive(Clone, Debug)]
pub struct CommittedAuthority {
    pub head: rtk_proto::JournalHead,
    pub change: AuthorityChange,
}

/// The core authority events and the broker's certified enrollment status extension.
#[derive(Clone, Debug)]
pub enum AuthorityChange {
    Renewal(rtk_identity::IdentityAuthorityKeyCertificate),
    Core(Box<rtk_proto::AuthorityEvent>),
    PrincipalStatus(rtk_proto::Signed<crate::wire::PrincipalStatus>),
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authority")
    }
}

/// What [`Authority`] does, over the broker's stores.
pub(crate) trait AuthorityOps: Send + Sync {
    fn commit(
        &self,
        space: SpaceId,
        event: rtk_proto::AuthorityEvent,
    ) -> Pending<'_, BrokerResult<AuthorityAck>>;
    fn state(
        &self,
        scope: rtk_proto::Scope,
        key: rtk_proto::DedupKey,
    ) -> Pending<'_, BrokerResult<Option<Vec<u8>>>>;
    fn committed(
        &self,
        scope: rtk_proto::Scope,
        after: u64,
        max: usize,
    ) -> Pending<'_, BrokerResult<Vec<CommittedAuthority>>>;
}

impl Authority {
    pub async fn declare_registration(
        &self,
        space: SpaceId,
        registration: RegistrationId,
        kind: RegistrationKind,
        registrant: rtk_types::PrincipalId,
    ) -> BrokerResult<AuthorityAck> {
        self.declare_from(space, registration, kind, registrant, None)
            .await
    }
    pub(crate) async fn declare_from(
        &self,
        space: SpaceId,
        registration: RegistrationId,
        kind: RegistrationKind,
        registrant: rtk_types::PrincipalId,
        device: Option<rtk_types::DeviceId>,
    ) -> BrokerResult<AuthorityAck> {
        self.0
            .commit(
                space,
                rtk_proto::AuthorityEvent::RegistrationDeclared {
                    device,
                    space,
                    registration,
                    kind,
                    registrant,
                },
            )
            .await
    }
    pub async fn registration_owner(
        &self,
        space: SpaceId,
        registration: RegistrationId,
    ) -> BrokerResult<Option<(rtk_types::PrincipalId, RegistrationKind)>> {
        Ok(self
            .registration_binding(space, registration)
            .await?
            .map(|(owner, kind, _)| (owner, kind)))
    }
    async fn registration_binding(
        &self,
        space: SpaceId,
        registration: RegistrationId,
    ) -> BrokerResult<
        Option<(
            rtk_types::PrincipalId,
            RegistrationKind,
            Option<rtk_types::DeviceId>,
        )>,
    > {
        self.0
            .state(
                rtk_proto::Scope::Space(space),
                crate::journal::registration_owner_key(registration),
            )
            .await?
            .map(|bytes| crate::wire::decode(&bytes))
            .transpose()
    }
    /// Replay up to 128 applied transitions after `after`. Services persist their last
    /// processed head and resume after restart, including when several objects changed in
    /// the same category. A scope awaiting journal repair is refused until it is applied.
    pub async fn committed(
        &self,
        scope: rtk_proto::Scope,
        after: u64,
        max: usize,
    ) -> BrokerResult<Vec<CommittedAuthority>> {
        self.0.committed(scope, after, max.clamp(1, 128)).await
    }

    /// Revocation state for a device, principal, secret or external-key binding. A failed
    /// lookup is not a negative answer; callers must keep the affected operation closed.
    pub async fn revoked(&self, target: rtk_proto::RevocationTarget) -> BrokerResult<bool> {
        let (scope, key) = crate::journal::revocation_state(&target);
        Ok(self.0.state(scope, key).await?.is_some())
    }
    /// End `link` of `space` (`revoked` or `expired`). The space must be one this broker
    /// sequences; any other is the uniform not-found.
    pub async fn end_link(
        &self,
        space: SpaceId,
        link: LinkId,
        end: LinkEnd,
    ) -> BrokerResult<AuthorityAck> {
        self.0
            .commit(
                space,
                rtk_proto::AuthorityEvent::LinkEnded { space, link, end },
            )
            .await
    }

    /// Remove `registration` of `space`.
    pub async fn remove_registration(
        &self,
        space: SpaceId,
        registration: RegistrationId,
        kind: RegistrationKind,
    ) -> BrokerResult<AuthorityAck> {
        self.0
            .commit(
                space,
                rtk_proto::AuthorityEvent::RegistrationRemoved {
                    space,
                    registration,
                    kind,
                },
            )
            .await
    }

    /// How `link` of `space` ended, if it did.
    pub async fn link_ended(&self, space: SpaceId, link: LinkId) -> BrokerResult<Option<LinkEnd>> {
        self.0
            .state(
                rtk_proto::Scope::Space(space),
                crate::journal::link_ended_key(link),
            )
            .await?
            .map(|bytes| crate::wire::decode(&bytes))
            .transpose()
    }

    /// Whether `registration` of `space` was removed, and what it was.
    pub async fn registration_removed(
        &self,
        space: SpaceId,
        registration: RegistrationId,
    ) -> BrokerResult<Option<RegistrationKind>> {
        if let Some(kind) = self.explicit_removal(space, registration).await? {
            return Ok(Some(kind));
        }
        if let Some((principal, RegistrationKind::Webhook, Some(device))) =
            self.registration_binding(space, registration).await?
            && self.webhook_revoked(principal, device).await?
        {
            return Ok(Some(RegistrationKind::Webhook));
        }
        Ok(None)
    }
    async fn explicit_removal(
        &self,
        space: SpaceId,
        registration: RegistrationId,
    ) -> BrokerResult<Option<RegistrationKind>> {
        self.0
            .state(
                rtk_proto::Scope::Space(space),
                crate::journal::registration_removed_key(registration),
            )
            .await?
            .map(|bytes| crate::wire::decode(&bytes))
            .transpose()
    }
    async fn webhook_revoked(
        &self,
        principal: rtk_types::PrincipalId,
        device: rtk_types::DeviceId,
    ) -> BrokerResult<bool> {
        use rtk_proto::RevocationTarget;
        Ok(self
            .revoked(RevocationTarget::Device { principal, device })
            .await?
            || self.revoked(RevocationTarget::Principal(principal)).await?
            || self
                .0
                .state(
                    rtk_proto::Scope::Principal(principal),
                    crate::journal::removed_device_key(device),
                )
                .await?
                .is_some())
    }
    /// A revocation in the principal journal ends service immediately. Project it
    /// into the space journal when a member reads the declarations, outside its actor.
    pub(crate) async fn retire_revoked(&self, entries: &[CommittedAuthority]) -> BrokerResult<()> {
        for entry in entries {
            if let AuthorityChange::Core(event) = &entry.change
                && let rtk_proto::AuthorityEvent::RegistrationDeclared {
                    space,
                    registration,
                    kind: RegistrationKind::Webhook,
                    registrant,
                    device: Some(device),
                } = event.as_ref()
                && self
                    .explicit_removal(*space, *registration)
                    .await?
                    .is_none()
                && self.webhook_revoked(*registrant, *device).await?
            {
                self.remove_registration(*space, *registration, RegistrationKind::Webhook)
                    .await?;
            }
        }
        Ok(())
    }
}

/// One authenticated request for a registered service.
#[derive(Clone, Debug)]
pub struct ServiceRequest {
    /// The authenticated device and principal.
    pub caller: Caller,
    /// The session's negotiated capabilities.
    pub selection: CapabilitySelection,
    /// The request frame.
    pub frame: Frame,
    /// The authority journal, for the events the service owns.
    pub authority: Authority,
}

/// A service handling the frames of one or more `(capability, op)` pairs.
pub trait FrameService: Send + Sync {
    /// Handle `request`, returning the response frames (their `corr` is set by the broker).
    fn handle(
        &self,
        request: ServiceRequest,
    ) -> Pin<Box<dyn Future<Output = Vec<Frame>> + Send + '_>>;
}

/// The routing table.
#[derive(Clone, Default)]
pub struct Router {
    routes: BTreeMap<(CapabilityId, String), Arc<dyn FrameService>>,
}

impl Router {
    /// Register `service` for `(cap, op)`. Refused for a pair the core owns or one already
    /// registered.
    pub fn register(
        &mut self,
        cap: CapabilityId,
        op: &str,
        service: Arc<dyn FrameService>,
    ) -> BrokerResult<()> {
        if crate::session::is_core(cap.as_str(), op) {
            return Err(BrokerError::Config(format!(
                "({cap}, {op}) is a core broker operation"
            )));
        }
        if rtk_types::capabilities::check_required(&cap).is_err() {
            // An unregistered (gated) or withdrawn capability is never offered (§23.4).
            return Err(BrokerError::Config(format!(
                "{cap} is not an active registered capability"
            )));
        }
        let key = (cap, op.to_owned());
        if self.routes.contains_key(&key) {
            return Err(BrokerError::Config(format!(
                "({}, {}) is already registered",
                key.0, key.1
            )));
        }
        self.routes.insert(key, service);
        Ok(())
    }

    /// The service for `(cap, op)`, if one is registered.
    pub fn route(&self, cap: &CapabilityId, op: &str) -> Option<Arc<dyn FrameService>> {
        self.routes.get(&(cap.clone(), op.to_owned())).cloned()
    }

    /// The capabilities the registered services handle.
    pub(crate) fn capabilities(&self) -> std::collections::BTreeSet<CapabilityId> {
        self.routes.keys().map(|(cap, _)| cap.clone()).collect()
    }
}

/// A link fetch (§13.4): `GET` or `POST` on `/l/<id>`. A `GET` never changes state;
/// redemption and drop-box deposits are `POST`s. Link URLs carry no credentials: the box key
/// stays in the fragment, which never reaches the broker.
#[derive(Clone, Debug)]
pub struct LinkRequest {
    /// Whether it is a `POST`.
    pub post: bool,
    /// The link ID.
    pub id: String,
    /// The `Accept` header, if any (an L0 instruction page varies by it).
    pub accept: Option<String>,
    /// The body of a `POST` (a redeemer's fresh public key, a deposit's ciphertext).
    pub body: Bytes,
    /// The `Authorization` header, if any: a drop-box deposit's descriptor credential travels
    /// there and never in the URL (§13.4).
    pub authorization: Option<String>,
    /// The coarse class of the caller's address, which is all the broker records of it.
    pub client: AddressClass,
    /// The authority journal: whether the link was revoked or expired, and ending it.
    pub authority: Authority,
}

/// The coarse address class the broker records for a link fetch (§13.8): enough for
/// `rtk explain link` to say which kinds of network reached it, never an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressClass {
    /// A public address.
    Public,
    /// A loopback, private or link-local address.
    Private,
    /// An oblivious relay forwarded the request, so no address is seen.
    Oblivious,
}

/// A link's answer, served with `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex` and
/// `Cache-Control: no-store`, and never as a redirect.
#[derive(Clone, Debug)]
pub struct LinkResponse {
    /// Its media type.
    pub content_type: String,
    /// Its body.
    pub body: Bytes,
}

/// What a link service answers.
pub enum LinkAnswer {
    /// What the link serves.
    Served(LinkResponse),
    /// A repeatable object with non-consuming instructions (§13.8).
    Object(LinkResponse, http::HeaderValue),
    /// The live link cannot supply the requested representation. No read was counted.
    NotAcceptable,
    /// The uniform not-found: an unknown, expired, revoked and already redeemed link are
    /// indistinguishable (§13.4).
    NotFound,
    /// This request did nothing, and the same one may be made again: the link takes no more for
    /// now, or a passing fault kept this broker from looking.
    Busy,
    /// The answer depends on somebody else, who may take a while. The caller waits for it
    /// without holding a place among the workers that serve links.
    Later {
        /// The answer.
        answer: Pin<Box<dyn Future<Output = LinkAnswer> + Send>>,
        /// What is true meanwhile, for a caller that can wait no longer.
        meanwhile: LinkResponse,
    },
}

impl From<Option<LinkResponse>> for LinkAnswer {
    fn from(answer: Option<LinkResponse>) -> Self {
        answer.map_or(LinkAnswer::NotFound, LinkAnswer::Served)
    }
}

/// The link service (`rtk-links`).
pub trait LinkService: Send + Sync {
    /// Answer `request`.
    fn serve(&self, request: LinkRequest) -> Pin<Box<dyn Future<Output = LinkAnswer> + Send + '_>>;

    /// What a `POST` with a body is told when this broker stops before the service answered it:
    /// it may have taken effect. The same for every link, whether there is one or not.
    fn interrupted(&self) -> LinkAnswer {
        LinkAnswer::NotFound
    }
}

/// Where a socketless member's frames go: the frames a WSS session would carry (ciphertext,
/// annotations, forwarded receipts), in order.
pub trait FrameSink: Send + Sync {
    /// The sink's identity for its pool's per-sink bound (a webhook endpoint, a platform).
    fn key(&self) -> Vec<u8>;

    /// Take `frames` for `device`; once taken, delivering them (and retrying, deduplicated by
    /// message ID at the member) is the sink's. False ends the session, and a new one resumes
    /// from the member's cursors.
    fn deliver(
        &self,
        device: DeviceId,
        frames: Vec<Frame>,
        authority: Authority,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}
