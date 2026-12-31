//! Endpoint-side filtering and the platform boundary. No bridge delivery duplicates the
//! attempt state machine: only EffectRunner may invoke the private ExternalSystem below.
use crate::error::{malformed, mapped};
use crate::notice::{Locator, Notice};
use crate::registration::{Mode, Registration};
use crate::{Error, Platform, Result};
use rtk_delivery::{
    self as outbound, BridgeAuthorization, BridgeRoute, NotifyAuthorization, OutboundKind,
};
use rtk_policy::{
    DerivativeExportDecision, DerivativeKind, ProjectionStore, evaluate_derivative_export_kind,
};
use rtk_proto::{DerivativePolicy, DisclosedObject, DisclosurePath, RecipientClass};
use rtk_sdk::{
    BrokerClient, CallResult, Disclosure, EffectOutcome, EffectPermit, EffectRunner,
    ExternalDeclaration, ExternalResponse, ExternalSystem, LookupAnswer,
};
use rtk_types::{
    DurationMs, E3Stance, EffectClass, MessageRef, Outcome, PrincipalId, RequestId, SecretHandleId,
    SpaceId, ThreadId, Timestamp,
};
use rtk_webhooks::workers::Workers;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, future::Future, sync::Arc};

pub use crate::notice::SECRET_PLACEHOLDER;
pub const WITHHELD_PLACEHOLDER: &str = "a message you cannot see here; open it in a native client,";
#[cfg(feature = "custodian-http")]
use rtk_custodian::adapter::platform::MAX_FILE as MAX_PLATFORM_FILE;
#[cfg(not(feature = "custodian-http"))]
const MAX_PLATFORM_FILE: usize = 512 * 1024;
const MAX_PLATFORM_FILES: usize = 16;
/// Install before endpoint creation/opening so each platform has its declared E3 stance.
pub fn operation_descriptors(platform: Platform) -> Result<Vec<rtk_policy::OperationDescriptor>> {
    [
        ("notify", OutboundKind::NotifyNotice),
        ("post", platform.outbound_kind()),
        ("delete", OutboundKind::BurnDeletion),
    ]
    .into_iter()
    .chain((platform == Platform::Voice).then_some(("end", OutboundKind::PhoneEnd)))
    .map(|(verb, kind)| {
        let op = format!("rtk.bridges.{}.{verb}", platform.name());
        rtk_policy::OperationDescriptor::new(
            &op,
            "rtk.bridges.delivery/1",
            [rtk_policy::Right::new(&op).map_err(mapped)?],
            rtk_types::OpClass::Act,
            EffectClass::E3,
            kind.default_stance(),
            false,
            false,
        )
        .map_err(mapped)
    })
    .collect()
}
/// Attachments are ordinary disclosed content, never secret envelopes or attachment keys.
#[derive(Clone, Serialize, Deserialize)]
pub struct File {
    pub name: String,
    pub media_type: String,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}
/// This endpoint-side input deliberately cannot carry a SecretHandle or SecretPayload.
pub enum Content {
    Text { text: String, files: Vec<File> },
    Secret,
    Decision,
    LocatorOnly,
}
impl Content {
    /// Classify the native payload before adding any independently authorized files.
    /// Secret metadata and approval bodies never become platform text.
    pub fn from_payload(payload: &rtk_proto::Payload) -> Self {
        match payload {
            rtk_proto::Payload::Text(text) => Self::Text {
                text: text.text.clone(),
                files: vec![],
            },
            rtk_proto::Payload::Secret(_) => Self::Secret,
            rtk_proto::Payload::ApprovalRequest(_) | rtk_proto::Payload::Approval(_) => {
                Self::Decision
            }
            _ => Self::LocatorOnly,
        }
    }
}
pub enum MessageOrigin {
    Native,
    BridgeAsserted {
        registration: rtk_types::RegistrationId,
    },
}
pub struct MirrorInput {
    pub message: MessageRef,
    /// The thread it was said in, for which its author may have decided apart (PRD §12.9).
    pub thread: ThreadId,
    pub author: PrincipalId,
    pub policy: DerivativePolicy,
    pub per_principal_burn: bool,
    pub origin: MessageOrigin,
    pub content: Content,
    pub locator: Locator,
}
/// A request contains no platform credential. A custodian transport injects the configured
/// handle's credential only at the pinned origin, after checking the journaled UseEffect.
#[derive(Clone, Serialize, Deserialize)]
pub struct PlatformRequest {
    pub method: String,
    pub path: String,
    pub content_type: String,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}
pub trait PlatformTransport: Send + Sync {
    /// Pinned service origin, included in the SDK's argument commitment.
    fn origin(&self) -> &str;
    /// Select the credential-free grammar this custodian transport accepts.
    fn request(&self, delivery: &Delivery, registration: &Registration) -> Result<PlatformRequest>;
    /// The exact use of `credential` that [`Self::send`] makes with `request`, for the attempt to
    /// commit to. None where no custodian is asked.
    fn uses(&self, _credential: SecretHandleId, _request: &PlatformRequest) -> Option<[u8; 32]> {
        None
    }
    fn send(
        &self,
        credential: SecretHandleId,
        request: PlatformRequest,
        permit: &EffectPermit,
    ) -> impl Future<Output = CallResult> + Send;
    /// Whether the platform itself says now that only people let into the conversation read it.
    /// Asked of GitHub alone, whose repositories change it (PRD §25 E3).
    fn private(&self, credential: SecretHandleId) -> impl Future<Output = Result<bool>> + Send {
        let _ = credential;
        async { Ok(true) }
    }
    /// The keys that alone can read what `registration` says to `user`, where its room is encrypted.
    /// Refused while somebody else is in that room.
    fn keys_of(
        &self,
        registration: &Registration,
        user: &str,
    ) -> impl Future<Output = Result<BTreeSet<String>>> + Send {
        let relay = registration.config().matrix_relay();
        let _ = user;
        async move {
            if relay {
                return Err(Outcome::CapabilityAbsent.into());
            }
            Ok(BTreeSet::new())
        }
    }
}
/// A transport shared by the outbound posts and the inbound reads of one platform account.
impl<T: PlatformTransport + ?Sized> PlatformTransport for Arc<T> {
    fn origin(&self) -> &str {
        (**self).origin()
    }
    fn request(&self, delivery: &Delivery, registration: &Registration) -> Result<PlatformRequest> {
        (**self).request(delivery, registration)
    }
    fn uses(&self, credential: SecretHandleId, request: &PlatformRequest) -> Option<[u8; 32]> {
        (**self).uses(credential, request)
    }
    fn send(
        &self,
        credential: SecretHandleId,
        request: PlatformRequest,
        permit: &EffectPermit,
    ) -> impl Future<Output = CallResult> + Send {
        (**self).send(credential, request, permit)
    }
    fn private(&self, credential: SecretHandleId) -> impl Future<Output = Result<bool>> + Send {
        (**self).private(credential)
    }
    fn keys_of(
        &self,
        registration: &Registration,
        user: &str,
    ) -> impl Future<Output = Result<BTreeSet<String>>> + Send {
        (**self).keys_of(registration, user)
    }
}
/// Real-time domain decisions. Called again before each network call, including retries;
/// implementations obtain policy, burn and authority from their owning crates.
/// For content posts, re-evaluate G3 (consent using `evaluate_derivative_export_kind`
/// and `CONSENT_FRESHNESS`, and whether the message burned) on every call. Stale, missing
/// or withdrawn consent withholds queued content. Burn deletions and notices do not
/// export the original content and must not require author consent or an unburned message.
/// All kinds require G4 (current authority and network policy); registration liveness is
/// also enforced by the driver. A burn must never prevent its own deletion request.
pub trait BoundaryChecks: Send + Sync {
    fn check(
        &self,
        registration: &Registration,
        message: MessageRef,
        kind: OutboundKind,
    ) -> impl Future<Output = Result<()>> + Send;
}
#[derive(Clone, Serialize, Deserialize)]
enum Body {
    Notice(Vec<u8>),
    Post {
        text: String,
        files: Vec<File>,
        /// What the text says when a file had to be left out after all.
        file_fallback: Option<String>,
    },
    Delete {
        post: String,
    },
    Mms {
        text: String,
        urls: Vec<String>,
    },
    #[cfg_attr(not(any(feature = "openpgp", feature = "smime")), allow(dead_code))]
    Mail(Vec<u8>),
    /// A statement from the bridge itself to one platform account: the link code, what a
    /// conversation start creates. It carries no author's content.
    Direct {
        user: String,
        text: String,
    },
    Phone(Phone),
}
/// What a voice bridge does to a telephone call (PRD §17.6 "Phone: voice").
#[derive(Clone, Serialize, Deserialize)]
pub enum Phone {
    /// Ring the attachment's number and carry the call's audio over `stream_url`: from its answer
    /// on, the carrier and the provider hear what is said in the call.
    Ring {
        stream_url: String,
    },
    /// The bridge's own words to the person on the telephone.
    Say {
        resume: Option<String>,
        leg: String,
        text: String,
    },
    /// Turn away a call that nobody answered.
    Reject {
        leg: String,
    },
    Hangup {
        leg: String,
    },
}
impl Phone {
    fn ends(&self) -> bool {
        matches!(self, Self::Reject { .. } | Self::Hangup { .. })
    }
}
/// Which effect about a message this is (PRD §10.3, §10.6). The copy of a message, the request to
/// delete it, the bridge's own statement about it and each command to a telephone are effects of
/// their own. Under one identity, a decision about the first would be refused as soon as the next
/// was attempted.
#[derive(Clone, Copy)]
pub(crate) enum Part<'a> {
    Copy,
    Deletion,
    Statement,
    Phone(&'a Phone),
}
/// The Discord channel a message was posted in, where it is not the attachment's first.
pub(crate) fn posted_in(
    registration: rtk_types::RegistrationId,
    message: MessageRef,
) -> Result<Vec<u8>> {
    crate::store::key("posted-in", &(registration, message))
}
/// What became of a bridge's copy of a burned message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyState {
    /// The platform took the request for every part of the post.
    Requested,
    /// A part may still be there. The bridge asks again.
    Trying,
    /// The platform refused for good.
    Refused,
    /// The platform takes nothing back.
    Kept,
    /// It was sent and no answer named what arrived, a file of it included.
    Unconfirmed,
}
/// What became of the files of such a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyFiles {
    /// It had none.
    None,
    /// They go with the message.
    Included,
    /// They outlive the request, wholly or in the platform's history.
    Stay,
    /// Nobody can say: the post is older than the bridge's record of its files.
    Unnamed,
}
impl CopyFiles {
    /// The files of a post on `platform` that was made with `files` of them, where that is known.
    pub fn of(platform: Platform, files: Option<u64>) -> Self {
        match files {
            Some(0) => Self::None,
            // A Discord message holds its own files, whenever it was posted.
            None if platform != Platform::Discord => Self::Unnamed,
            _ if rtk_policy::files_after_burn(platform.name()).is_some() => Self::Stay,
            _ => Self::Included,
        }
    }
}
#[derive(Clone, Serialize)]
pub struct Delivery {
    registration: rtk_types::RegistrationId,
    generation: rtk_types::Generation,
    message: MessageRef,
    queued_at: Timestamp,
    content_allowed: bool,
    body: Body,
    /// The space whose request and attempt journal carry this delivery when it is not the
    /// message's own. Never part of the sealed plan: the executor chooses where it records.
    #[serde(skip)]
    carrier: Option<SpaceId>,
    /// The platform's own thread it is posted in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thread: Option<String>,
    /// The subject of a plain mail, and the mails it follows.
    #[cfg(feature = "email")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mail: Option<crate::email::MailHead>,
}
impl Delivery {
    /// Post in this thread of the platform instead of straight into the conversation.
    pub(crate) fn in_thread(mut self, thread: Option<String>) -> Self {
        self.thread = thread;
        self
    }
    /// The files this delivery carries, already filtered by [`Self::mirror`].
    pub fn files(&self) -> &[File] {
        match &self.body {
            Body::Post { files, .. } => files,
            _ => &[],
        }
    }
    /// Name an address for each file instead of carrying it, for a provider that fetches files
    /// (Twilio). A file with no address is left out, and the text says so. Withheld, secret and
    /// decision deliveries cannot acquire attachments here.
    pub fn with_mms_media(
        mut self,
        registration: &Registration,
        addresses: Vec<Option<String>>,
    ) -> Result<Self> {
        if registration.config.platform != Platform::Sms
            || self.registration != registration.config.id
            || !self.content_allowed
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let Body::Post {
            text,
            files,
            file_fallback,
        } = &self.body
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        if files.is_empty() || files.len() != addresses.len() {
            return Err(Outcome::Malformed.into());
        }
        let mut text = text.clone();
        if addresses.contains(&None) {
            let marker = file_fallback.as_deref().ok_or(Error(Outcome::Malformed))?;
            let kept_text = mark_omission(&mut text, marker, Platform::Sms);
            self.content_allowed = kept_text || addresses.iter().any(Option::is_some);
        }
        let urls: Vec<String> = addresses.into_iter().flatten().collect();
        for url in &urls {
            if url.len() > 4096
                || rtk_net::Destination::parse(url).map_err(mapped)?.protocol()
                    != rtk_net::Protocol::Https
            {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        self.body = if urls.is_empty() {
            Body::Post {
                text,
                files: vec![],
                file_fallback: None,
            }
        } else {
            Body::Mms { text, urls }
        };
        Ok(self)
    }
    /// Reopen the SDK's signed, sealed plan, retaining its original enqueue time, body and
    /// event identity. Current consent/burn/authority are still checked by `run` on every call.
    pub async fn restore(
        registration: &Registration,
        runner: &EffectRunner,
        request: RequestId,
    ) -> Result<Self> {
        Self::restore_in(registration, runner, registration.config.space, request).await
    }
    /// As [`Self::restore`], for a delivery whose request lives in `carrier`.
    pub async fn restore_in(
        registration: &Registration,
        runner: &EffectRunner,
        carrier: SpaceId,
        request: RequestId,
    ) -> Result<Self> {
        let args = runner
            .outbound_arguments(carrier, request)
            .await
            .map_err(mapped)?;
        let delivery = Self::decode_plan(registration, carrier, &args)?;
        delivery
            .check_notice_origin(registration, runner, request)
            .await?;
        Ok(delivery)
    }

    pub(crate) fn decode_plan(
        registration: &Registration,
        carrier: SpaceId,
        args: &[u8],
    ) -> Result<Self> {
        #[derive(Serialize, Deserialize)]
        struct Stored {
            registration: rtk_types::RegistrationId,
            generation: rtk_types::Generation,
            message: MessageRef,
            queued_at: Timestamp,
            content_allowed: bool,
            body: Body,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            thread: Option<String>,
            #[cfg(feature = "email")]
            #[serde(default, skip_serializing_if = "Option::is_none")]
            mail: Option<crate::email::MailHead>,
        }
        let (event, payload) = rtk_sdk::OutboundEvent::decode_arguments(args).map_err(mapped)?;
        let stored: Stored = rtk_codec::from_slice(&payload).map_err(malformed)?;

        let delivery = Self {
            registration: stored.registration,
            generation: stored.generation,
            message: stored.message,
            queued_at: stored.queued_at,
            content_allowed: stored.content_allowed,
            body: stored.body,
            carrier: None,
            thread: stored.thread,
            #[cfg(feature = "email")]
            mail: stored.mail,
        }
        .carried_in(carrier);
        if stored.registration != registration.config.id
            || stored.generation != registration.config.generation
            || event.registration != stored.registration
            || event.generation != stored.generation
            || event.message != delivery.identity()
            || stored.message.space != registration.config.space
        {
            return Err(Outcome::TargetMismatch.into());
        }
        delivery.disclosure_path(&registration.config.mode)?;
        Ok(delivery)
    }

    async fn check_notice_origin(
        &self,
        registration: &Registration,
        runner: &EffectRunner,
        request: RequestId,
    ) -> Result<()> {
        if matches!(self.body, Body::Notice(_)) {
            let config = registration.config();
            runner
                .require_local_request(
                    self.request_space(),
                    request,
                    config.registrant,
                    config.device,
                )
                .await
                .map_err(mapped)?;
        }
        Ok(())
    }
    /// Record this delivery's request and attempts in `carrier`, a space the executing
    /// endpoint administers, instead of the message's space. Authority, consent and burn
    /// checks still name the message's space; only the journal location moves.
    pub fn carried_in(mut self, carrier: SpaceId) -> Self {
        self.carrier = (carrier != self.message.space).then_some(carrier);
        self
    }
    /// Author, accept and claim this delivery's request in `carrier`, a space this endpoint
    /// created, under this endpoint's own authority (PRD §10.6). The operation's right is
    /// added to the carrier's broker owner role first, so no other member's space carries a
    /// request this executor could not authorize. The request is addressed to `executor`.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        client: &BrokerClient,
        carrier: SpaceId,
        executor: PrincipalId,
        platform: Platform,
        request: RequestId,
        now: Timestamp,
    ) -> Result<()> {
        rtk_env::failpoint!("bridge.outbound.planned")
            .map_err(|_| Error(Outcome::JournalUnavailable))?;
        endpoint
            .submit_outbound(
                client,
                carrier,
                executor,
                self.operation(platform),
                self.arguments()?,
                request,
                now,
            )
            .await
            .map_err(mapped)?;
        rtk_env::failpoint!("bridge.outbound.submitted")
            .map_err(|_| Error(Outcome::JournalUnavailable))?;
        Ok(())
    }
    /// Whether this is the bridge's own statement to a platform user, not a mirrored message.
    pub fn is_statement(&self) -> bool {
        matches!(self.body, Body::Direct { .. } | Body::Phone(_))
    }
    /// Whether the author's own content is in this delivery, rather than a placeholder.
    pub fn carries_content(&self) -> bool {
        self.content_allowed
    }
    /// Where the request, claim and attempt journal for this delivery live.
    pub fn request_space(&self) -> SpaceId {
        self.carrier.unwrap_or(self.message.space)
    }
    /// The message reference inside the SDK's outbound identity: the message itself, or a
    /// digest-derived reference in the carrier space, which must contain the identity's space.
    fn identity(&self) -> MessageRef {
        let part = match &self.body {
            Body::Delete { .. } => Part::Deletion,
            Body::Direct { .. } => Part::Statement,
            Body::Phone(phone) => Part::Phone(phone),
            Body::Notice(_) | Body::Post { .. } | Body::Mms { .. } | Body::Mail(_) => Part::Copy,
        };
        Self::carried_identity(self.message, part, self.request_space())
    }

    fn carried_identity(message: MessageRef, part: Part<'_>, carrier: SpaceId) -> MessageRef {
        let named = match part {
            Part::Copy if message.space == carrier => return message,
            Part::Copy => rtk_codec::to_vec(&("rtk-bridges.carried", message)),
            Part::Deletion => rtk_codec::to_vec(&("rtk-bridges.deletion", message)),
            Part::Statement => rtk_codec::to_vec(&("rtk-bridges.statement", message)),
            Part::Phone(phone) => rtk_codec::to_vec(&("rtk-bridges.phone", message, phone)),
        };
        MessageRef {
            space: carrier,
            seq: rtk_types::Seq(0),
            header_digest: rtk_types::HeaderDigest::from_bytes(rtk_crypto::sha256(
                &named.unwrap_or_default(),
            )),
        }
    }

    /// Check the exact registration, generation and source before retiring a
    /// flight. Only an unsettled request needs permission to execute again.
    pub(crate) async fn settled(
        registration: &Registration,
        runner: &EffectRunner,
        client: &BrokerClient,
        carrier: SpaceId,
        request: RequestId,
        source: MessageRef,
        part: Part<'_>,
    ) -> Result<Option<rtk_sdk::EffectStanding>> {
        let config = registration.config();
        if source.space != config.space {
            return Err(Outcome::TargetMismatch.into());
        }
        let event = rtk_sdk::OutboundEvent {
            registration: config.id,
            generation: config.generation,
            message: Self::carried_identity(source, part, carrier),
        };
        let settled = runner
            .settled_outbound(client, event, request)
            .await
            .map_err(mapped)?;
        if matches!(
            settled,
            Some(rtk_sdk::EffectStanding::Done | rtk_sdk::EffectStanding::Ended)
        ) && matches!(config.mode, Mode::Notify { .. })
        {
            runner
                .require_local_request(carrier, request, config.registrant, config.device)
                .await
                .map_err(mapped)?;
        }
        if settled == Some(rtk_sdk::EffectStanding::Done) {
            registration
                .count_duplicates(runner, carrier, request)
                .await?;
        }
        Ok(settled)
    }
    /// Native authenticated grammar, after the endpoint has filtered the disclosure.
    #[cfg(feature = "custodian-http")]
    pub fn bound_request(
        &self,
        registration: &Registration,
        from: &str,
    ) -> Result<PlatformRequest> {
        use rtk_custodian::adapter::platform::{File as NativeFile, Request};
        if self.registration != registration.config.id
            || self.generation != registration.config.generation
        {
            return Err(Outcome::TargetMismatch.into());
        }
        let place = registration.config.place();
        // A thread of Discord's is a channel, and that channel its address.
        let channel = self
            .thread
            .as_deref()
            .filter(|_| registration.config.platform == Platform::Discord);
        let target = channel.unwrap_or(place).to_owned();
        if registration.config.matrix_relay() {
            if !crate::registration::relay_sealed_built(Platform::Matrix) {
                return Err(Outcome::CapabilityAbsent.into());
            }
            match &self.body {
                Body::Post { text, files, .. } => {
                    return native_request(Request::MatrixRelay {
                        registration: registration.config.id,
                        room: target,
                        action: rtk_custodian::adapter::platform::Relay::Post {
                            text: text.clone(),
                            files: files
                                .iter()
                                .map(|f| NativeFile {
                                    name: f.name.clone(),
                                    media_type: f.media_type.clone(),
                                    bytes: f.bytes.clone(),
                                })
                                .collect(),
                            only: None,
                        },
                    });
                }
                // The room is the one address there, so it has to be theirs alone.
                Body::Direct { user, text } => {
                    return native_request(Request::MatrixRelay {
                        registration: registration.config.id,
                        room: target,
                        action: rtk_custodian::adapter::platform::Relay::Post {
                            text: text.clone(),
                            files: Vec::new(),
                            only: Some(user.clone()),
                        },
                    });
                }
                Body::Delete { .. } => {}
                _ => return Err(Outcome::PolicyDenied.into()),
            }
        }
        let native = match &self.body {
            Body::Mms { text, urls } => Request::PostMedia {
                target,
                text: text.clone(),
                urls: urls.clone(),
            },
            Body::Delete { post } => Request::Delete {
                target,
                post: post.clone(),
            },
            Body::Mail(mime) => Request::Mail {
                from: from.into(),
                to: target,
                mime: mime.clone(),
            },
            Body::Notice(notice) => Request::Notify {
                target,
                notice: notice.clone(),
            },
            Body::Phone(phone) => {
                use rtk_custodian::adapter::platform::PhoneCommand;
                Request::Phone(match phone.clone() {
                    Phone::Ring { stream_url } => PhoneCommand::Dial {
                        to: target,
                        stream_url,
                    },
                    Phone::Say { leg, text, resume } => PhoneCommand::Speak {
                        call: leg,
                        text,
                        resume,
                    },
                    Phone::Reject { leg } => PhoneCommand::Reject { call: leg },
                    Phone::Hangup { leg } => PhoneCommand::Hangup { call: leg },
                })
            }
            Body::Direct { user, text } => {
                #[cfg(feature = "email")]
                if registration.config.platform == Platform::Email {
                    return native_request(Request::Mail {
                        from: from.into(),
                        to: user.clone(),
                        mime: crate::email::mirror_mail(from, user, self.mail.as_ref(), text, &[])?,
                    });
                }
                Request::Post {
                    target: if *user == registration.config.target {
                        place.to_owned()
                    } else {
                        user.clone()
                    },
                    text: text.clone(),
                    files: Vec::new(),
                    thread: None,
                }
            }
            Body::Post {
                text,
                files,
                file_fallback: _fallback,
            } => {
                if matches!(registration.config.mode, Mode::RelaySealed) {
                    return Err(Outcome::CapabilityAbsent.into());
                }
                #[cfg(feature = "email")]
                if registration.config.platform == Platform::Email {
                    return native_request(Request::Mail {
                        from: from.into(),
                        to: target.clone(),
                        mime: fit_mail(text, files, _fallback.as_deref(), |text, files| {
                            crate::email::mirror_mail(
                                from,
                                &target,
                                self.mail.as_ref(),
                                text,
                                files,
                            )
                            .map(|mail| (mail, ()))
                        })?
                        .0,
                    });
                }
                Request::Post {
                    target,
                    text: text.clone(),
                    files: files
                        .iter()
                        .map(|f| NativeFile {
                            name: f.name.clone(),
                            media_type: f.media_type.clone(),
                            bytes: f.bytes.clone(),
                        })
                        .collect(),
                    thread: self.thread.clone().filter(|_| channel.is_none()),
                }
            }
        };
        native_request(native)
    }

    pub fn notice(
        registration: &Registration,
        notice: Notice,
        message: MessageRef,
        authorization: &NotifyAuthorization,
        now: Timestamp,
    ) -> Result<Self> {
        let Mode::Notify { opt_ins, .. } = registration.config.mode else {
            return Err(Outcome::PolicyDenied.into());
        };
        outbound::authorize_notify(authorization).map_err(mapped)?;
        if !opt_ins.permits(notice.event(), notice.has_sender_alias())
            || message.space != registration.config.space
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Self::new(
            registration,
            message,
            now,
            Body::Notice(notice.bytes().map_err(mapped)?),
        ))
    }
    pub fn mirror(
        registration: &Registration,
        input: MirrorInput,
        mut checks: BridgeAuthorization,
        projections: &ProjectionStore,
        now: Timestamp,
        freshness: rtk_types::DurationMs,
    ) -> Result<Self> {
        if matches!(registration.config.mode, Mode::Notify { .. })
            || input.message.space != registration.config.space
        {
            return Err(Outcome::PolicyDenied.into());
        }
        checks.secret |= matches!(input.content, Content::Secret);
        checks.per_principal_burn |= input.per_principal_burn;
        checks.consent = match evaluate_derivative_export_kind(
            now,
            input.author,
            input.message.space,
            &input.policy,
            projections,
            DerivativeKind::Bridge {
                platform: registration.config.platform.name().into(),
                thread: Some(input.thread),
            },
            Some(registration.config.id),
            freshness,
        ) {
            Ok(DerivativeExportDecision::Allowed) => Ok(()),
            Ok(_) => Err(Outcome::PolicyDenied),
            Err(e) => Err(rtk_types::HasOutcome::outcome(&e)),
        };
        if matches!(input.origin, MessageOrigin::BridgeAsserted { registration: origin } if origin != registration.config.id)
        {
            checks.consent = Err(Outcome::PolicyDenied);
        }
        let route = outbound::bridge_route(
            &checks,
            matches!(registration.config.mode, Mode::RelaySealed),
        );
        let mut content_allowed = false;
        let body = match route {
            BridgeRoute::NotBridged(o) => return Err(o.into()),
            BridgeRoute::Placeholder(_) => Body::Post {
                text: format!(
                    "{} {}",
                    if checks.secret {
                        SECRET_PLACEHOLDER
                    } else {
                        WITHHELD_PLACEHOLDER
                    },
                    input.locator.as_str()
                ),
                files: vec![],
                file_fallback: None,
            },
            BridgeRoute::Content => match input.content {
                Content::Text { text, files } => {
                    let (text, files, retained) =
                        bounded_content(registration.config.platform, &text, files, &input.locator);
                    content_allowed = retained;
                    let file_fallback = (matches!(
                        registration.config.platform,
                        Platform::Email | Platform::Sms
                    ) && !files.is_empty())
                    .then(|| locator_placeholder(&input.locator));
                    Body::Post {
                        text,
                        files,
                        file_fallback,
                    }
                }
                Content::Decision | Content::LocatorOnly => Body::Post {
                    text: input.locator.as_str().into(),
                    files: vec![],
                    file_fallback: None,
                },
                Content::Secret => return Err(Outcome::PolicyDenied.into()),
            },
        };
        let mut delivery = Self::new(registration, input.message, now, body);
        delivery.content_allowed = content_allowed;
        Ok(delivery)
    }
    /// Plain mail normally renders at the transport. Resolve a possible file-only
    /// fallback before journaling so a resumed post reports the same disclosure.
    #[cfg(feature = "email")]
    pub(crate) fn fit_plain_email(
        mut self,
        from: &str,
        to: &str,
        mut head: crate::email::MailHead,
    ) -> Result<Self> {
        if !self.content_allowed {
            // Of what does not cross, the title of its thread does not either.
            head.subject = crate::email::MIRROR_SUBJECT.into();
        }
        let head = self.mail.insert(head);
        if let Body::Post {
            text,
            files,
            file_fallback: Some(marker),
        } = &self.body
        {
            let mut reduced = text.clone();
            if !mark_omission(&mut reduced, marker, Platform::Email)
                && crate::email::mirror_mail(from, to, Some(head), text, files)?.len()
                    > MAX_PLATFORM_FILE
            {
                self.body = Body::Post {
                    text: reduced,
                    files: Vec::new(),
                    file_fallback: None,
                };
                self.content_allowed = false;
            }
        }
        Ok(self)
    }

    /// Give a statement to a mail address an identifier of its own, by which an answer to it is
    /// known. Returns the identifier.
    #[cfg(feature = "email")]
    pub(crate) fn answerable(&mut self) -> String {
        let thread = crate::email::MailThread::following(None, &mut rtk_crypto::OsRng);
        let id = thread.id().to_owned();
        self.mail = Some(crate::email::MailHead {
            subject: crate::email::MIRROR_SUBJECT.into(),
            thread,
        });
        id
    }
    /// Only an already filtered mirror body may be wrapped in protected mail. The email
    /// module encrypts the complete MIME, including the true subject and attachment names.
    #[cfg(any(feature = "openpgp", feature = "smime"))]
    #[allow(clippy::too_many_arguments)]
    pub fn protect_email(
        mut self,
        registration: &Registration,
        from: &str,
        date: &str,
        subject: &str,
        key: &crate::email::BoundEncryptionKey,
        now: Timestamp,
        rng: &mut dyn rtk_crypto::Rng,
        parent: Option<&crate::email::MailThread>,
    ) -> Result<(Self, crate::email::MailThread)> {
        if registration.config.id != self.registration
            || !matches!(registration.config.mode, Mode::RelaySealed)
            || registration.config.platform != Platform::Email
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let Body::Post {
            text,
            files,
            file_fallback,
        } = &self.body
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        let (bytes, thread, retained) =
            fit_mail(text, files, file_fallback.as_deref(), |text, files| {
                crate::email::protect(
                    from,
                    &registration.config.target,
                    date,
                    if self.content_allowed {
                        subject
                    } else {
                        crate::email::OUTER_SUBJECT
                    },
                    text,
                    files,
                    key,
                    now,
                    rng,
                    parent,
                )
                .map(|mail| mail.into_parts())
            })?;
        self.content_allowed &= retained;
        self.body = Body::Mail(bytes);
        Ok((self, thread))
    }
    fn new(
        registration: &Registration,
        message: MessageRef,
        queued_at: Timestamp,
        body: Body,
    ) -> Self {
        Self {
            registration: registration.config.id,
            generation: registration.config.generation,
            message,
            queued_at,
            content_allowed: false,
            body,
            carrier: None,
            thread: None,
            #[cfg(feature = "email")]
            mail: None,
        }
    }
    /// A statement from the bridge to one platform account, about `about` in the registration's
    /// space: it identifies the delivery in the ledger and discloses nothing of any author.
    pub fn direct(
        registration: &Registration,
        about: MessageRef,
        user: &str,
        text: &str,
        now: Timestamp,
    ) -> Result<Self> {
        crate::store::check_id(user)?;
        if matches!(registration.config.mode, Mode::Notify { .. })
            || about.space != registration.config.space
            || text.is_empty()
            || !fits_text(registration.config.platform, text)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if !registration.config.platform.reaches_accounts() && user != registration.config.target {
            return Err(Outcome::CapabilityAbsent.into());
        }
        // A pair is already addressed to its one user, and a statement may be for the whole
        // conversation; anyone else is addressed by account.
        let user = if user.starts_with('@') || user == registration.config.target {
            user.to_owned()
        } else {
            crate::identity::Account {
                platform: registration.config.platform,
                workspace: registration.config.namespace.clone(),
                user: user.to_owned(),
            }
            .direct_target()
        };
        Ok(Self::new(
            registration,
            about,
            now,
            Body::Direct {
                user,
                text: text.into(),
            },
        ))
    }
    /// What the bridge does to a telephone call, about the space's call that `about` announced.
    pub fn phone(
        registration: &Registration,
        about: MessageRef,
        phone: Phone,
        now: Timestamp,
    ) -> Result<Self> {
        if registration.config.platform != Platform::Voice
            || about.space != registration.config.space
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Self::new(registration, about, now, Body::Phone(phone)))
    }
    pub async fn burn_delete(
        registration: &Registration,
        message: MessageRef,
        now: Timestamp,
    ) -> Result<Self> {
        let (post, _) = registration
            .store
            .post_for(registration.config.id, message)
            .await?
            .ok_or(Error(Outcome::NotFound))?;
        let channel = registration
            .store
            .get(posted_in(registration.config.id, message)?)
            .await?;
        Ok(Self::new(registration, message, now, Body::Delete { post }).in_thread(channel))
    }
    /// What a person who burned a message reads of the copy on `platform`, posted at `at`.
    pub fn deletion_notice(
        platform: Platform,
        at: Timestamp,
        state: CopyState,
        files: CopyFiles,
    ) -> String {
        let minutes = at.as_millis() / 60_000;
        let (hour, minute) = ((minutes / 60) % 24, minutes % 60);
        let state = match state {
            CopyState::Unconfirmed => {
                let what = match files {
                    CopyFiles::None => "What arrived there",
                    _ => "What arrived there, files included,",
                };
                return format!(
                    "sent to {} at {hour:02}:{minute:02} without an answer that names it. {what} may stay: the bridge cannot ask for its deletion.",
                    platform.display_name(),
                );
            }
            CopyState::Requested => "deletion requested, not guaranteed.",
            CopyState::Trying => "not deleted yet; the bridge keeps asking for it.",
            CopyState::Refused => "the platform refused to delete it, or a file of it.",
            CopyState::Kept => "it cannot be taken back from there.",
        };
        let mut notice = format!(
            "copied to {} at {hour:02}:{minute:02}; {state}",
            platform.display_name(),
        );
        let files = match files {
            CopyFiles::None => return notice,
            CopyFiles::Included => "The request covers its files.",
            CopyFiles::Stay => {
                rtk_policy::files_after_burn(platform.name()).unwrap_or("Its files stay there.")
            }
            CopyFiles::Unnamed => {
                "It was posted before the bridge kept the names of files: any file it had stays there."
            }
        };
        notice.push(' ');
        notice.push_str(files);
        notice
    }
    pub fn arguments(&self) -> Result<Vec<u8>> {
        rtk_sdk::OutboundEvent {
            registration: self.registration,
            message: self.identity(),
            generation: self.generation,
        }
        .arguments(&rtk_codec::to_vec(self).map_err(malformed)?)
        .map_err(mapped)
    }
    pub fn event_id(&self, request: RequestId) -> Result<rtk_types::EffectId> {
        outbound::outbound_event_id(self.registration, self.identity(), request, self.generation)
            .map_err(mapped)
    }
    fn authorize_horizon(
        &self,
        platform: Platform,
        request: RequestId,
        now: Timestamp,
    ) -> Result<()> {
        let kind = self.kind(platform);
        let classification =
            rtk_delivery::classify_operation(Some(rtk_delivery::EffectDeclaration {
                class: Some(EffectClass::E3),
                stance: kind.default_stance(),
                duplicate_tolerant: kind.default_stance() == E3Stance::AtLeastOnce,
                internal_transaction_dedup_fence: false,
                synchronous_durability: false,
                durable_external_keys: false,
                external_lookup: false,
                external_retention: DurationMs::ZERO,
                retry_horizon: rtk_types::defaults::RETRY_HORIZON,
                redrive_horizon: rtk_types::defaults::REDRIVE_WINDOW,
                clock_skew: rtk_types::defaults::SIGNATURE_FRESHNESS,
            }))
            .map_err(mapped)?;
        // The outbound machine owns admission and horizon decisions. The SDK owns the one
        // durable attempt machine; this layer must not create a second attempt journal.
        let mut outbound = outbound::OutboundMachine::new(
            kind,
            self.event_id(request)?,
            request,
            classification,
            self.queued_at,
        )
        .map_err(mapped)?;
        outbound
            .authorize(outbound::AuthorizationDecision::Authorized, now)
            .map_err(mapped)?;
        Ok(())
    }
    pub fn kind(&self, platform: Platform) -> OutboundKind {
        match self.body {
            Body::Notice(_) => OutboundKind::NotifyNotice,
            Body::Delete { .. } => OutboundKind::BurnDeletion,
            Body::Phone(ref phone) if phone.ends() => OutboundKind::PhoneEnd,
            _ => platform.outbound_kind(),
        }
    }
    pub fn operation(&self, platform: Platform) -> String {
        format!(
            "rtk.bridges.{}.{}",
            platform.name(),
            match self.body {
                Body::Notice(_) => "notify",
                Body::Delete { .. } => "delete",
                Body::Phone(ref phone) if phone.ends() => "end",
                _ => "post",
            }
        )
    }
    pub fn descriptor(&self, platform: Platform) -> Result<rtk_policy::OperationDescriptor> {
        rtk_policy::OperationDescriptor::new(
            self.operation(platform),
            "rtk.bridges.delivery/1",
            [rtk_policy::Right::new(self.operation(platform)).map_err(mapped)?],
            rtk_types::OpClass::Act,
            EffectClass::E3,
            self.kind(platform).default_stance(),
            false,
            false,
        )
        .map_err(mapped)
    }
    fn disclosure_path(&self, mode: &Mode) -> Result<Option<DisclosurePath>> {
        let path = match (&self.body, mode) {
            (Body::Delete { .. }, _) => return Ok(None),
            (Body::Phone(phone), _) if phone.ends() => return Ok(None),
            (Body::Notice(bytes), Mode::Notify { opt_ins, .. }) => {
                let event = opt_ins.check_frozen(bytes).map_err(mapped)?;
                DisclosurePath::Notify(event.as_str().into())
            }
            (Body::Notice(_), _) | (_, Mode::Notify { .. }) => {
                return Err(Outcome::TargetMismatch.into());
            }
            (_, Mode::Mirror) => DisclosurePath::Bridge("mirror".into()),
            (_, Mode::RelaySealed) => DisclosurePath::Bridge("relay-sealed".into()),
        };
        rtk_labels::catalog::path_for(&path).map_err(mapped)?;
        Ok(Some(path))
    }
    /// Run a sequenced, claimed SDK request whose arguments equal `arguments()`. The request
    /// and its claim are created by the endpoint surface, which also grants the named right.
    #[allow(clippy::too_many_arguments)]
    pub async fn run<T: PlatformTransport, G: BoundaryChecks>(
        &self,
        registration: &Registration,
        runner: &EffectRunner,
        client: &BrokerClient,
        request: RequestId,
        transport: &T,
        checks: &G,
        workers: &Workers,
        clock: Arc<dyn rtk_env::Clock>,
    ) -> Result<EffectOutcome> {
        if self.registration != registration.config.id
            || self.generation != registration.config.generation
        {
            return Err(Outcome::TargetMismatch.into());
        }
        registration
            .config
            .platform
            .require(registration.config.credential)?;
        self.check_notice_origin(registration, runner, request)
            .await?;
        self.authorize_horizon(registration.config.platform, request, clock.now())?;
        let system = System {
            // The delivery's attempt commits to the very request the custodian will send.
            platform_request: transport.request(self, registration).ok(),
            delivery: self,
            registration,
            path: self.disclosure_path(&registration.config.mode)?,
            transport,
            checks,
            workers,
            clock,
            target: format!("{}#{}", transport.origin(), registration.config.target),
        };
        let outcome = runner
            .run(client, self.request_space(), request, &system)
            .await
            .map_err(mapped)?;
        if matches!(
            outcome,
            EffectOutcome::Done { .. }
                | EffectOutcome::DoneWithoutAnswer { .. }
                | EffectOutcome::Recovered { .. }
        ) {
            registration
                .count_duplicates(runner, self.request_space(), request)
                .await?;
        }
        // A refusal of a repeat says nothing about the first post. Each run can
        // advance the log revision, so hand the current one to the reconciler.
        Ok(match outcome {
            EffectOutcome::FailedDefinite {
                earlier_open: true, ..
            } => {
                runner
                    .hand_over(self.request_space(), request)
                    .await
                    .map_err(mapped)?;
                EffectOutcome::OutcomeUnknown { reason: None }
            }
            other => other,
        })
    }
}
#[cfg(feature = "custodian-http")]
fn native_request(request: rtk_custodian::adapter::platform::Request) -> Result<PlatformRequest> {
    Ok(PlatformRequest {
        method: "BOUND".into(),
        path: request.operation().into(),
        content_type: "application/rtk-platform".into(),
        body: request.encode().map_err(mapped)?,
    })
}
fn bounded_content(
    platform: Platform,
    text: &str,
    files: Vec<File>,
    locator: &Locator,
) -> (String, Vec<File>, bool) {
    let mut omitted_file = files.len() > MAX_PLATFORM_FILES;
    let mut total = 0usize;
    let mut accepted = Vec::with_capacity(files.len().min(MAX_PLATFORM_FILES));
    for file in files.into_iter().take(MAX_PLATFORM_FILES) {
        if file.name.is_empty()
            || file.name.len() > 255
            || file.media_type.len() > 255
            || file.name.chars().any(char::is_control)
            || file.media_type.chars().any(char::is_control)
        {
            omitted_file = true;
            continue;
        }
        let fits = file.bytes.len() <= MAX_PLATFORM_FILE
            && total
                .checked_add(file.bytes.len())
                .is_some_and(|n| n <= MAX_PLATFORM_FILE);
        if fits {
            total += file.bytes.len();
            accepted.push(file);
        } else {
            omitted_file = true;
        }
    }
    if text.len() > 32 * 1024 {
        return (locator_placeholder(locator), vec![], false);
    }
    let mut text = text.to_owned();
    let kept_text = if omitted_file {
        mark_omission(&mut text, &locator_placeholder(locator), platform)
    } else if !fits_text(platform, &text) {
        text = locator_placeholder(locator);
        false
    } else {
        !text.is_empty()
    };
    let retained = kept_text || !accepted.is_empty();
    (text, accepted, retained)
}

/// Whether original text remains beside the omission marker.
fn mark_omission(text: &mut String, marker: &str, platform: Platform) -> bool {
    if text.ends_with(marker) && fits_text(platform, text) {
        return text.len() > marker.len();
    }
    let had_text = !text.is_empty();
    text.push('\n');
    text.push_str(marker);
    if !had_text || !fits_text(platform, text) {
        text.clear();
        text.push_str(marker);
        return false;
    }
    true
}

#[cfg(feature = "email")]
fn fit_mail<T>(
    text: &str,
    files: &[File],
    fallback: Option<&str>,
    mut render: impl FnMut(&str, &[File]) -> Result<(Vec<u8>, T)>,
) -> Result<(Vec<u8>, T, bool)> {
    let mut retained = true;
    let mut mail = render(text, files)?;
    if mail.0.len() > MAX_PLATFORM_FILE
        && let Some(marker) = fallback
    {
        let mut reduced = text.to_owned();
        retained = mark_omission(&mut reduced, marker, Platform::Email);
        mail = render(&reduced, &[])?;
    }
    if mail.0.len() > MAX_PLATFORM_FILE {
        return Err(Outcome::Malformed.into());
    }
    Ok((mail.0, mail.1, retained))
}

fn locator_placeholder(locator: &Locator) -> String {
    format!("{WITHHELD_PLACEHOLDER} {}", locator.as_str())
}
fn fits_text(platform: Platform, text: &str) -> bool {
    if text.len() > 32 * 1024 {
        return false;
    }
    #[cfg(feature = "custodian-http")]
    if platform == Platform::Slack {
        return rtk_custodian::adapter::platform::slack_text(text, []).is_some();
    }
    #[cfg(feature = "custodian-http")]
    if platform == Platform::Telegram {
        return rtk_custodian::adapter::platform::telegram_text(text).is_some();
    }
    text.len()
        <= match platform {
            Platform::Discord => 2_000,
            // Ten parts of a text message, which is as many as a carrier joins up again. Twilio
            // refuses a longer one.
            Platform::Sms => 1_530,
            _ => 32 * 1024,
        }
}
struct System<'a, T, G> {
    platform_request: Option<PlatformRequest>,
    delivery: &'a Delivery,
    registration: &'a Registration,
    path: Option<DisclosurePath>,
    transport: &'a T,
    checks: &'a G,
    workers: &'a Workers,
    clock: Arc<dyn rtk_env::Clock>,
    target: String,
}
impl<T: PlatformTransport, G: BoundaryChecks> ExternalSystem for System<'_, T, G> {
    fn declaration(&self) -> ExternalDeclaration {
        ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: self
                .delivery
                .kind(self.registration.config.platform)
                .default_stance()
                == E3Stance::AtLeastOnce,
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn disclosure(&self) -> Option<Disclosure> {
        Some(Disclosure {
            object: DisclosedObject::Message(self.delivery.message),
            path: self.path.clone()?,
            recipient_class: RecipientClass::NamedPlatform,
            // A bridge that names no operator counts as host-operated (PRD §17.6); one that
            // names its operator and infrastructure is a declared third party.
            host_operated: self
                .registration
                .config
                .placement
                .host_operated(&Default::default()),
            expiry: None,
        })
    }
    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        LookupAnswer::Unknown
    }
    async fn uses(&self, _: Option<rtk_proto::LedgerId>, _: &str, _: &[u8]) -> Option<[u8; 32]> {
        self.transport.uses(
            self.registration.config.credential?,
            self.platform_request.as_ref()?,
        )
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        let failed = |o: Outcome| {
            CallResult::Refused(ExternalResponse {
                status: Some(403),
                body: o.to_string().into_bytes(),
            })
        };
        if let Err(e) = self.delivery.authorize_horizon(
            self.registration.config.platform,
            permit.request,
            self.clock.now(),
        ) {
            return failed(e.0);
        }
        if op != self.delivery.operation(self.registration.config.platform)
            || self.delivery.arguments().as_deref() != Ok(args)
            || self.delivery.event_id(permit.request) != Ok(permit.effect)
            || (self
                .delivery
                .kind(self.registration.config.platform)
                .disclosure()
                && permit.disclosure.is_none())
            || (matches!(self.delivery.body, Body::Notice(_))
                && permit.executor != self.registration.config.device)
        {
            return failed(Outcome::PolicyDenied);
        }
        // A telephone call is ended whatever became of the attachment that placed it: a detached
        // bridge or a space that no longer holds is a reason to hang up, not to stay on the line.
        let kind = self.delivery.kind(self.registration.config.platform);
        let _admitted = if kind == OutboundKind::PhoneEnd {
            None
        } else {
            let admitted = if let Body::Delete { post } = &self.delivery.body {
                // Only the exact platform object recorded for this registration.
                let stored = self
                    .registration
                    .store
                    .post_for(self.registration.config.id, self.delivery.message)
                    .await;
                if !matches!(stored, Ok(Some((ref id, _))) if id == post) {
                    return failed(Outcome::PolicyDenied);
                }
                None
            } else {
                let Ok(admitted) = self.registration.admit(self.clock.now()).await else {
                    return failed(Outcome::PolicyDenied);
                };
                Some(admitted)
            };
            if let Err(e) = self
                .checks
                .check(self.registration, self.delivery.message, kind)
                .await
            {
                return failed(e.0);
            }
            admitted
        };
        let Ok(worker) = self.workers.acquire(
            self.registration.config.id,
            self.registration.config.registrant,
            self.clock.now(),
        ) else {
            return CallResult::NotSent;
        };
        let Some(request) = self.platform_request.as_ref() else {
            return failed(Outcome::CapabilityAbsent);
        };
        let Some(credential) = self.registration.config.credential else {
            return failed(Outcome::CapabilityAbsent);
        };
        let mut result = self
            .transport
            .send(credential, request.clone(), permit)
            .await;
        if let CallResult::Done(response) = &result
            && self.registration.config.platform == Platform::Slack
            && let Err(outcome) = slack_response_outcome(&response.body)
        {
            result = match outcome {
                Outcome::TargetUnavailable | Outcome::OutcomeUnknown { .. } => {
                    CallResult::Ambiguous(response.clone())
                }
                _ => CallResult::Refused(response.clone()),
            };
        }
        let healthy = match &result {
            CallResult::Done(_) => true,
            // Who ends a call that is already over learns nothing bad of the provider.
            CallResult::Refused(response) => kind == OutboundKind::PhoneEnd && call_over(response),
            _ => false,
        };
        worker.complete(healthy, self.clock.now());
        if let CallResult::Done(response) = &result
            && !matches!(self.delivery.body, Body::Delete { .. } | Body::Phone(_))
        {
            match post_id(self.registration.config.platform, &response.body) {
                Ok(Some(id)) => {
                    if self
                        .registration
                        .store
                        .remember_post(
                            self.registration.config.platform,
                            self.registration.config.namespace.clone(),
                            id,
                            self.delivery.files().len(),
                            self.registration.config.id,
                            self.delivery.message,
                            self.clock.now(),
                        )
                        .await
                        .is_err()
                    {
                        return CallResult::Ambiguous(response.clone());
                    }
                }
                Err(_) => return CallResult::Ambiguous(response.clone()),
                _ => {}
            }
        }
        result
    }
}
/// Whether the provider refused a command because it has no such telephone call any more.
pub(crate) fn call_over(response: &ExternalResponse) -> bool {
    matches!(response.status, Some(404 | 410 | 422))
}
pub fn post_id(platform: Platform, body: &[u8]) -> Result<Option<String>> {
    if body.len() > 64 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    if platform == Platform::Email {
        return Ok(None);
    }
    let json: serde_json::Value = serde_json::from_slice(body).map_err(malformed)?;
    if platform == Platform::Slack {
        slack_response_outcome(body).map_err(Error::from)?;
    }
    if let Some(parts) = json.get("bridge_parts") {
        // The text and each of its files are apart there; the custodian names them all, so that a
        // burn takes back every one.
        let parts: Vec<String> = serde_json::from_value(parts.clone()).map_err(malformed)?;
        let id = parts.join(" ");
        crate::store::check_post(&id)?;
        return Ok(Some(id));
    }
    let value = match platform {
        Platform::Slack => json.get("ts"),
        Platform::Sms => json.pointer("/data/id").or_else(|| json.get("sid")),
        _ => json.get("id"),
    }
    .ok_or(Error(Outcome::Malformed))?;
    let id = if let Some(v) = value.as_str() {
        v.to_owned()
    } else if let Some(v) = value.as_u64() {
        v.to_string()
    } else {
        return Err(Outcome::Malformed.into());
    };
    crate::store::check_id(&id)?;
    Ok(Some(id))
}

fn slack_response_outcome(body: &[u8]) -> core::result::Result<(), Outcome> {
    let json: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| Outcome::OutcomeUnknown { reason: None })?;
    if json.get("ok") == Some(&serde_json::Value::Bool(true)) {
        return Ok(());
    }
    if json.get("ok") != Some(&serde_json::Value::Bool(false)) {
        return Err(Outcome::OutcomeUnknown { reason: None });
    }
    let retryable = matches!(
        json.get("error").and_then(serde_json::Value::as_str),
        Some("ratelimited" | "fatal_error" | "internal_error" | "service_unavailable")
    );
    Err(if retryable {
        Outcome::TargetUnavailable
    } else {
        Outcome::PolicyDenied
    })
}
