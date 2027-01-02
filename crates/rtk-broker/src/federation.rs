//! Federation (§18.1, §18.6, §18.7, §5): brokers of different orgs peer, and a space includes
//! members homed on different brokers.
//!
//! - **Peering.** Each peer is pinned by its broker signing key, the CA its certificates chain
//!   to, its address, the orgs whose principals it homes and the handle domains whose KT it
//!   hosts. Peers meet on a separate listener that requires a client certificate (a peer without
//!   client authentication is refused), and each side then signs a hello over both broker IDs
//!   and the connection's TLS exporter with its broker key. The broker with the lower ID dials,
//!   through `rtk-net`, over a WebSocket on that mutually authenticated TLS connection.
//!   A peer carries nothing unless a witnessed head of each of its orgs' logs is less than an hour
//!   old. The broker reads them from those logs itself ([`crate::LogSource`]).
//! - **Spaces across brokers.** A space is sequenced by the broker its creator is homed at. A
//!   home broker locates a space it does not sequence among its peers, and forwards each request
//!   its device makes for it to the sequencer, with the device's certificate and principal
//!   credential; the sequencer checks them against its pinned org roots and the peer homing that
//!   org, and runs the request in a proxied session of the device, whose deliveries it sends
//!   back to the home broker for the device's own session. A device connects to its home broker
//!   only: a broker refuses a direct session of a principal a peer homes. When either side of
//!   that pairing ends (the device's session, the proxied session, or the link), the other ends
//!   too and the device resumes from its cursors. Only the sequencer sees the whole space's
//!   metadata; the home broker sees its devices' traffic (§18.7).
//! - **Routing.** Every forwarded message carries a route header: a message ID, the path of
//!   brokers it took, and a hop limit. A broker refuses a message whose path already holds it or
//!   whose hops are spent, and processes each message ID once, answering a duplicate from the
//!   first answer. A home broker not peered with a space's sequencer reaches it through a
//!   forwarding broker (§18.7): asked to locate a space, a broker that does not sequence it asks
//!   its own peers (never one already on the question's path) and answers with the relays
//!   between it and the sequencer, and the home broker takes the shortest answer. A forwarding
//!   broker relays the device's requests toward the sequencer and the sequencer's deliveries and
//!   pairing ends back, extending the path and spending a hop each time; it relays only for a
//!   peer pinned to speak for the device's org, and a sequencer serves a relayed device only for
//!   a peer pinned to speak for its org.
//! - **Revocation first.** Revocations of a broker's homed principals go to every peer on a
//!   priority lane. After local confirmation only a frame already taken may finish first.
//!   Each pass follows the applied index to a fixed tail so other nodes cannot keep extending it.
//!   A reconnect replays from the peer's checkpoints. Each event carries the principal's credential, so a peer checks
//!   under the org's pinned root that the principal belongs to an org the sender speaks for; it
//!   then commits the revocation journal-first to its own authority journal, enforces it like
//!   its own (§18.6), and sends it from that journal to its other peers, so a
//!   sequencer behind a forwarding broker gets it too. A link coming up carries every revocation
//!   the broker holds for the orgs the peer does not speak for. One that no authority key held here
//!   proves takes no effect and holds up none behind it: it is kept until those keys change
//!   (`crate::unproven`).
//!   Space-scoped secret ends use signed member notices on their own
//!   bounded lane behind revocations. They replay by member cursor before ordinary
//!   items, without giving a nonmember peer a copy of the journal.
//! - **Replacements.** The members of a space can appoint another server of its sequencer's org
//!   (§18.4). The operator of each partner pins it beside the lost one and says which one it
//!   `replaces`. It homes nobody: it answers for the spaces it was appointed to, and passes on the
//!   revocations of the org that its stores hold. Its link asks for no fresh head of the org's log,
//!   which may have been lost with the home. Every admission still does. A peer's device goes
//!   through its home to it like to any sequencer, and decides itself, by the votes, whether it
//!   takes what comes from there.
//! - **Handles.** A handle of a domain a peer hosts resolves through that peer's KT, by exact
//!   match, and an unknown name gets the same not-found as any other (§18.1, §13.9).
//! - **Introductions.** A sender's requests about an introduction to a principal of a peer's org go
//!   to that peer, pinned for the org, which keeps the introduction under its recipient like any
//!   other. They reach only a direct peer: no broker passes them on (§12.9, §18.1).
//! - **Identity journals.** A member reads the identity journal of a principal of its space at
//!   the space's sequencer (§4.6). When a peer homes the principal, the sequencer asks that peer,
//!   pinned for the principal's org, for the page over the link, with what admitted the
//!   principal to the space: the home's historical device validation and the named
//!   sequencer's signed completed admission. A captured consent or a receipt addressed to
//!   another peer grants nothing. The proof keeps verifying after the device key leaves KT
//!   and after home primary restoration. The sequencer checks the actual reader against its
//!   current roster; the home signs the journal receipts and page progress.
//!
//! Every queue here is bounded: a link's lanes, the work a link runs at once (a request past it
//! is answered `overloaded`), the questions open at each peer (further ones wait), the located-space
//! cache and the message-ID memory.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use crate::DeviceAddress;
use futures::{SinkExt, StreamExt};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_env::log::{Step, note};
use rtk_kt::LookupIdentifier;
use rtk_proto::{
    AuthorityEvent, BrokerId, DeviceCertificate, Frame, PrincipalCredential, SessionId, Signed,
    Statement,
};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, HasOutcome, OrgId, Outcome, SpaceId, Timestamp};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use crate::authority::Foreign;
use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::partner_keys::PartnerKeys;
use crate::router::Router;
use crate::session::{Session, Sessions};
use crate::unproven::ForeignRevocation;

/// The hop limit a forwarded message starts with: a home broker, at most three forwarding
/// brokers, and the sequencer.
pub const MAX_HOPS: u8 = 4;
/// The longest path a route header may carry.
const MAX_PATH: usize = 8;
/// How long a forwarded request or query waits for its answer.
pub(crate) const ANSWER_WAIT: Duration = Duration::from_secs(30);
/// How long a locate query on behalf of another broker waits for each peer, before halving.
const LOCATE_WAIT: Duration = Duration::from_secs(5);
/// Each level of a nested locate query waits half as long as the one that asked it.
fn nested_wait(path: &[BrokerId]) -> Duration {
    LOCATE_WAIT / 2u32.saturating_pow(path.len().min(8) as u32)
}
/// A link with nothing to say sends a ping this often; one silent for four times as long ends.
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(10);
/// Messages queued on each of a link's lanes before senders wait.
const LANE: usize = 256;
/// Message IDs remembered for deduplication.
const SEEN: usize = 8_192;
/// Located spaces remembered.
const ROUTES: usize = 65_536;
/// Devices whose requests one broker relays at once.
const RELAYS: usize = 65_536;
/// The largest encoded link message.
const MAX_MESSAGE: usize = 8 << 20;
/// Requests, locate queries and lookups one link runs at once.
const IN_FLIGHT: usize = 256;
/// What else a link runs at once, for the agreement of an own cluster. The asker holds back everything
/// else at [`IN_FLIGHT`], so nothing takes this room.
const AGREEMENT: usize = 64;
/// Devices that one message from a partner can wake.
const WOKEN: usize = 256;
/// Questions, of those [`IN_FLIGHT`], other than where a space is that this broker has open at one peer.
/// They may take as long as [`ANSWER_WAIT`]. The rest is for the question where a space is: without its
/// answer nobody hears that a space does not exist.
const OTHERS: usize = 192;
/// Questions about additions, of those [`OTHERS`], that this broker has open at one peer.
const ADDITIONS: usize = 32;
/// Earlier home sessions of a peer's device that are remembered.
const EARLIER: usize = 8;

/// The statement class of a peer hello, signed with the broker key.
pub const PEER_HELLO: StatementClass =
    StatementClass::new("ratatoskr.broker.peer-hello", KeyClass::Broker);

/// One pinned peer broker.
#[derive(Clone, Debug)]
pub struct Peer {
    /// The peer broker's signing key.
    pub key: VerifyingKey,
    /// The DNS name its federation certificate is issued for.
    pub name: String,
    /// The address that name is pinned to (no DNS lookup is made).
    pub address: SocketAddr,
    /// The CA certificates its TLS certificates chain to.
    pub roots: Vec<CertificateDer<'static>>,
    /// The orgs whose principals it homes.
    pub orgs: BTreeSet<OrgId>,
    /// The handle domains whose KT it hosts.
    pub handle_domains: BTreeSet<String>,
    /// Independently pinned, witnessed KT for each org this peer homes or relays.
    pub kt: BTreeMap<OrgId, crate::PeerKt>,
}

impl Peer {
    /// Its broker ID, by the key it is pinned with.
    pub fn id(&self) -> BrokerId {
        BrokerId::from_key(&self.key)
    }

    fn url(&self) -> String {
        format!("wss://{}:{}/v1/federation", self.name, self.address.port())
    }
}

/// This broker's federation settings.
pub struct FederationSettings {
    /// Where the peer listener listens.
    pub listen: SocketAddr,
    /// The certificate (server and client) this broker presents to peers.
    pub identity: rtk_net::tls::TlsIdentity,
    /// The pinned peers.
    pub peers: Vec<Peer>,
}

/// A peer's signed greeting, bound to the TLS connection it is sent on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerHello {
    /// The sender.
    pub from: BrokerId,
    /// The intended receiver.
    pub to: BrokerId,
    /// The connection's TLS exporter value.
    pub exporter: [u8; 32],
    /// When it was sent.
    pub at: Timestamp,
    /// The sender's signed key changes ([`crate::KeyNews`]), for a receiver that still pins an
    /// older key (§7.6). They prove themselves, so the receiver reads them before it can check
    /// this greeting.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
    pub key_changes: Vec<u8>,
}

impl Statement for PeerHello {
    fn statement_class(&self) -> StatementClass {
        PEER_HELLO
    }
}

/// The recipient's home asks the named sequencer about one shared space
/// after declining an introduction (§12.9). No introduction content travels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMembership {
    home: BrokerId,
    sequencer: BrokerId,
    space: SpaceId,
    sender: DeviceAddress,
    key: VerifyingKey,
    recipient: rtk_types::PrincipalId,
    nonce: [u8; 32],
}

/// A fresh roster attestation and the recipient's consent to this sequencer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipProof {
    attestation: Signed<SharedMembership>,
    admission: Signed<rtk_proto::admission::AdmissionReceipt>,
}

impl Statement for SharedMembership {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.federation.shared-membership/1", KeyClass::Broker)
    }
}

/// A forwarded message's route header (§18.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// The message ID every broker deduplicates by.
    pub message: [u8; 32],
    /// The brokers it passed through, the sender last.
    pub path: Vec<BrokerId>,
    /// Hops it may still take.
    pub hops_left: u8,
}

impl Route {
    pub(crate) fn new(from: BrokerId, message: [u8; 32]) -> Self {
        Self {
            message,
            path: vec![from],
            hops_left: MAX_HOPS,
        }
    }
}

/// The device a forwarded request is made for, as its home broker authenticated it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Origin {
    /// Its device certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// Its principal's credential.
    pub credential: Signed<PrincipalCredential>,
    /// Enrollment restrictions authenticated by the home broker, preserved by relays.
    pub probationary: bool,
    /// The org's identity-authority certificates as the home broker holds them, which may renew
    /// those the peer pinned (§4.1). Omitted where there are none, as by peers from before it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<rtk_identity::IdentityAuthorityKeyCertificate>,
    /// Intermediate brokers, in the order of the request path (§18.7).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub forwarders: Vec<crate::wire::Forwarder>,
}

impl<'de> Deserialize<'de> for Origin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            certificate: Signed<DeviceCertificate>,
            credential: Signed<PrincipalCredential>,
            probationary: bool,
            #[serde(default)]
            authorities:
                rtk_proto::compat::Newer<Vec<rtk_identity::IdentityAuthorityKeyCertificate>>,
            #[serde(default)]
            forwarders: rtk_proto::compat::Newer<Vec<crate::wire::Forwarder>>,
        }
        let fields: Fields = rtk_proto::compat::fields(deserializer)?;
        Ok(Self {
            certificate: fields.certificate,
            credential: fields.credential,
            probationary: fields.probationary,
            authorities: fields.authorities.0,
            forwarders: fields.forwarders.0,
        })
    }
}

/// What travels on a link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeerMessage {
    /// Witness-authenticated historical heads, retained on the peer outside sender backups.
    JournalHeads(Box<crate::WitnessedHeads>),
    /// Every revocation in the sender's startup snapshot has preceded this marker.
    AuthoritySynced,
    /// Resume the sender journal after the last fully applied batch in each scope.
    AuthorityResume {
        positions: BTreeMap<rtk_proto::Scope, (u64, rtk_proto::EntryHash)>,
    },
    /// Everything through this source position precedes this checkpoint.
    AuthorityPosition {
        positions: BTreeMap<rtk_proto::Scope, (u64, rtk_proto::EntryHash)>,
    },
    /// The receiver durably applied that snapshot; ordinary traffic may follow.
    AuthorityReady,
    /// Adopted Raft RPC for an explicitly configured cluster member, over this mutual-TLS link.
    #[cfg(feature = "raft")]
    RaftRequest {
        id: u64,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    /// The answer to a cluster RPC.
    #[cfg(feature = "raft")]
    RaftAnswer {
        id: u64,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    /// The greeting, first in each direction.
    Hello(Signed<PeerHello>),
    /// Does the receiver sequence this space, or reach the broker that does?
    Locate {
        /// The query.
        id: u64,
        /// The space.
        space: SpaceId,
        /// The brokers the query passed through, the sender last.
        path: Vec<BrokerId>,
    },
    /// The answer to a locate query.
    Located {
        /// The query.
        id: u64,
        /// How many forwarding brokers stand between the receiver and the space's sequencer
        /// (none when the receiver sequences it); `None` when the receiver cannot reach it.
        relays: Option<u8>,
    },
    /// A device's request for a space the receiver sequences or forwards toward its sequencer.
    Request {
        /// The request.
        id: u64,
        /// Its route.
        route: Route,
        /// The space the frame is for.
        space: SpaceId,
        /// The device's session at its home broker.
        session: SessionId,
        /// The device.
        origin: Box<Origin>,
        /// The device's frame.
        frame: Frame,
    },
    /// The sequencer established visibility for this exact request (§13.9).
    /// This only changes the wait for the answer. It grants no access.
    Visible {
        id: u64,
    },
    /// Check the present roster as the sequencer (§12.9).
    CheckMembership {
        id: u64,
        question: Box<SharedMembership>,
    },
    /// A live answer and the admission binding the recipient to this sequencer.
    MembershipChecked {
        id: u64,
        proof: Option<Box<MembershipProof>>,
    },
    /// The answer to a request.
    Response {
        /// The request.
        id: u64,
        /// The frames the device gets.
        frames: Vec<Frame>,
    },
    /// A frame for a device homed at the receiver, or one whose requests it relays.
    Deliver {
        /// Its route.
        route: Route,
        /// The device.
        device: DeviceAddress,
        /// The frame.
        frame: Frame,
    },
    /// The pairing of a device's home session and its proxied session at the sequencer ended
    /// on the sender's side; the receiver ends its side, and the device resumes from its
    /// cursors.
    Ended {
        /// The device.
        device: DeviceAddress,
        /// The device's session at its home broker.
        session: SessionId,
    },
    /// The sender sequenced something for these devices, which the receiver homes and which have no
    /// session there. Content-free, like the ping it leads to (§5, §11.4).
    Wake {
        /// The devices.
        devices: Vec<DeviceAddress>,
    },
    /// An authority event about a principal the sender homes (revocations, priority lane).
    Authority {
        /// Its route.
        route: Route,
        /// Revocation evidence only. Never install this key for admissions.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<Box<rtk_identity::IdentityAuthorityKeyCertificate>>,
        /// The principal's credential, naming its org.
        credential: Box<Signed<PrincipalCredential>>,
        /// The event.
        event: Box<AuthorityEvent>,
    },
    /// An exact-match KT lookup for a handle whose domain the receiver hosts.
    Lookup {
        /// The query.
        id: u64,
        /// The identifier.
        identifier: LookupIdentifier,
    },
    /// The answer to a lookup: the RCE lookup response, or nothing.
    Found {
        /// The query.
        id: u64,
        /// The response.
        #[serde(with = "serde_bytes")]
        response: Option<Vec<u8>>,
    },
    /// Legacy invitation evidence. Decoded for compatibility, uniformly refused: it is
    /// neither completed-admission evidence nor bound to the asking sequencer.
    JournalRead {
        /// The query.
        id: u64,
        /// The principal.
        principal: rtk_types::PrincipalId,
        /// The last position the member holds.
        after: u64,
        /// The space the member reads it through.
        space: SpaceId,
        /// The member.
        reader: rtk_types::PrincipalId,
        /// What admitted the principal's devices to `space`, as the sender's roster holds it.
        evidence: Vec<crate::wire::JoinEvidence>,
    },
    /// Historical device validation for an audience-bound permission, before admission.
    ValidateAdmission {
        id: u64,
        certificate: Box<rtk_proto::Signed<rtk_proto::DeviceCertificate>>,
        permission: Box<rtk_proto::Signed<crate::identity_admission::JournalPermission>>,
    },
    /// The home broker's historical validation or uniform refusal.
    AdmissionValidated {
        id: u64,
        validation: Option<Box<rtk_proto::Signed<crate::identity_admission::ValidatedAdmission>>>,
    },
    /// A journal read authenticated by completed membership at the named sequencing point.
    AdmittedJournalRead {
        id: u64,
        principal: rtk_types::PrincipalId,
        after: u64,
        space: SpaceId,
        reader: rtk_types::PrincipalId,
        admissions: Vec<rtk_proto::Signed<crate::identity_admission::AdmissionReceipt>>,
    },
    /// The answer to a journal read: the page with the receiver's receipts, or the outcome it
    /// is refused with (nothing at all when the receiver does not home the principal).
    Journal {
        /// The query.
        id: u64,
        /// The page.
        page: Option<Box<crate::wire::IdentityLog>>,
        /// Why there is none: the outcome the read is refused with.
        refused: Option<rtk_types::Outcome>,
    },
    /// A single hop inside a cluster, from the authority's node to the device's.
    EnrollmentPoll {
        id: u64,
        exchange: Box<crate::wire::EnrollmentExchange>,
        limit: u8,
    },
    /// The local requests selected for this poll.
    EnrollmentRequests {
        id: u64,
        requests: Vec<crate::wire::EnrollmentRequest>,
    },
    /// A heartbeat.
    Ping,
    /// The hosting log cannot answer an exact lookup (§13.9, §18.1).
    LookupUnavailable {
        id: u64,
    },
    /// The retained checkpoint is durable. This does not acknowledge any entries.
    JournalStored([u8; 32]),
    /// Passive feedback from the holder. Never used as recovery evidence.
    MirrorStatus {
        stored: u64,
        target: u64,
        problem: Option<crate::mirror::Problem>,
    },
    /// Authenticated owner fetching its own sealed journal on a recovery-only connection.
    FetchJournals(Signed<PeerHello>),
    JournalCoverage(crate::mirror::Coverage),
    FetchEntries,
    /// Ask for one committed successor, never beyond the advertised head.
    JournalNext {
        request_id: u64,
        evidence: bool,
        after: rtk_proto::JournalHead,
    },
    /// Part of a checkpoint bundle or sealed page. A page with just the request ID
    /// means the requested successor is unavailable. A first part replaces a partial retry.
    JournalPart {
        checkpoint: bool,
        first: bool,
        last: bool,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    /// A courier brought a send from a member homed at this peer (§5.1, §18.1).
    /// Check only the presented device and credential. No space or message travels here.
    CheckRelay {
        id: u64,
        certificate: Box<Signed<DeviceCertificate>>,
        credential: Box<Signed<PrincipalCredential>>,
    },
    /// The current home restriction, or no standing for that exact pair.
    RelayChecked {
        id: u64,
        probationary: Option<bool>,
    },
    /// The home broker of a webhook's owner asks the space's sequencer what it must know to serve it
    /// (§17.3, §18.7).
    HookQuestion {
        id: u64,
        route: Route,
        space: SpaceId,
        origin: Box<Origin>,
        question: crate::partner_hook::HookQuestion,
    },
    HookAnswer {
        id: u64,
        answer: Result<Box<crate::partner_hook::HookFacts>, rtk_types::Outcome>,
    },
}

impl PeerMessage {
    /// The message's encoding on a link.
    pub fn encode(&self) -> BrokerResult<Vec<u8>> {
        Ok(rtk_codec::to_vec(self)?)
    }

    /// Decode a link message, bounded.
    pub fn decode(bytes: &[u8]) -> BrokerResult<Self> {
        if bytes.len() > MAX_MESSAGE {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        crate::wire::decode(bytes)
    }
}

/// The digest naming a message for deduplication.
fn message_id(label: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut input = Vec::new();
    rtk_codec::write_bytes(&mut input, label.as_bytes());
    for part in parts {
        rtk_codec::write_bytes(&mut input, part);
    }
    rtk_crypto::sha256(&input)
}

/// Authority replay, scoped secret ends and ordinary traffic have separate bounded queues.
#[derive(Clone)]
struct Link {
    ready: Arc<LinkReady>,
    ends: mpsc::Sender<PeerMessage>,
    normal: mpsc::Sender<PeerMessage>,
    /// Ends the link. A revocation that cannot be handed over, or that the peer's side could
    /// not apply for a passing reason, resets the link: when it comes up again, every
    /// revocation of a homed principal is sent again in full (§18.6), so none is lost while
    /// the link stays up.
    reset: tokio_util::sync::CancellationToken,
}

impl Link {
    // Only sequencer notices go ahead. A request is still subject to
    // session ordering and the space actor's authorization and rate limit.
    fn lane(&self, message: &PeerMessage) -> &mpsc::Sender<PeerMessage> {
        if let PeerMessage::Deliver { frame, .. } = message
            && frame.is::<crate::wire::NoticeDeliver>()
            && let Ok(notice) = frame.open::<crate::wire::NoticeDeliver>()
            && matches!(notice.notice, crate::wire::Notice::SecretRevoked(_))
        {
            return &self.ends;
        }
        &self.normal
    }
}

#[derive(Default)]
struct LinkReady {
    // One outstanding offer. The durable retained file owns the latest snapshot.
    offer: tokio::sync::Notify,
    incoming: std::sync::atomic::AtomicBool,
    outgoing: std::sync::atomic::AtomicBool,
    /// One of the peer's revocations could neither be applied nor kept as things stood here. For the
    /// rest of this link no checkpoint moves, so the next one brings it again.
    turned_away: OnceLock<crate::unproven::Look>,
}

impl LinkReady {
    fn complete(&self) -> bool {
        self.incoming.load(Ordering::Acquire) && self.outgoing.load(Ordering::Acquire)
    }
}

/// The home sessions of one device that a peer spoke of.
struct Homes {
    latest: SessionId,
    /// Cancelled when `latest` ends or another follows it.
    over: CancellationToken,
    /// Those before it, or that ended before a request of theirs came: at most [`EARLIER`], the last first.
    earlier: VecDeque<SessionId>,
}

impl Homes {
    fn new(latest: SessionId) -> Self {
        Self {
            latest,
            over: CancellationToken::new(),
            earlier: VecDeque::new(),
        }
    }

    fn remember(&mut self, home: SessionId) {
        if !self.earlier.contains(&home) {
            self.earlier.push_front(home);
            self.earlier.truncate(EARLIER);
        }
    }
}

/// Whether one more device can be remembered. At [`RELAYS`] those whose last session ended are forgotten.
fn has_room(homes: &mut HashMap<DeviceAddress, Homes>) -> bool {
    if homes.len() >= RELAYS {
        homes.retain(|_, known| !known.over.is_cancelled());
    }
    homes.len() < RELAYS
}

type Urgent = (crate::wire::Recipient, Arc<crate::hub::LiveItem>);

/// One subscription per device, even when its home session reaches us over several links.
struct Proxied {
    ends: mpsc::Sender<Urgent>,
    peers: BTreeSet<BrokerId>,
    home: SessionId,
    session: Arc<Session>,
}

impl Proxied {
    /// Keep serving while another route to the same home session remains.
    fn disconnect(&mut self, peer: BrokerId) -> bool {
        self.peers.remove(&peer);
        if self.peers.is_empty() {
            self.session.closer.close(Outcome::TargetUnavailable);
            return false;
        }
        true
    }
}

/// A device whose requests this broker relays toward a sequencer: the broker they came from
/// and the device's home session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Relay {
    from: BrokerId,
    home: SessionId,
}

/// Recently seen message IDs with the answer each got.
#[derive(Default)]
struct Seen {
    order: VecDeque<[u8; 32]>,
    answers: HashMap<[u8; 32], Option<Vec<Frame>>>,
}

impl Seen {
    /// Record `id`; the earlier answer when it was already seen.
    fn check(&mut self, id: [u8; 32]) -> Option<Option<Vec<Frame>>> {
        if let Some(answer) = self.answers.get(&id) {
            return Some(answer.clone());
        }
        if self.order.len() >= SEEN
            && let Some(old) = self.order.pop_front()
        {
            self.answers.remove(&old);
        }
        self.order.push_back(id);
        self.answers.insert(id, None);
        None
    }

    fn answer(&mut self, id: [u8; 32], frames: Vec<Frame>) {
        if let Some(slot) = self.answers.get_mut(&id) {
            *slot = Some(frames);
        }
    }
}

#[derive(Default)]
struct Observed {
    operators: BTreeMap<BrokerId, crate::wire::Forwarder>,
    spaces: BTreeMap<SpaceId, BTreeSet<BrokerId>>,
}

struct Pending {
    peer: BrokerId,
    reply: oneshot::Sender<PeerMessage>,
    visibility: Option<crate::session::Visibility>,
}

/// A single progress indication on the same authenticated link as the question.
#[derive(Clone)]
pub(crate) struct VisibilityReport {
    link: mpsc::Sender<PeerMessage>,
    id: u64,
}

impl VisibilityReport {
    pub(crate) fn send(&self) {
        let _ = self.link.try_send(PeerMessage::Visible { id: self.id });
    }
}

/// The federation state of one broker.
pub(crate) struct Federation {
    pub(crate) own_statement: crate::wire::Forwarder,
    // Retain one statement per forwarder, shared across the spaces it serves.
    observed: Mutex<Observed>,
    id: BrokerId,
    /// This server's name towards the other nodes of its cluster. It differs from `id` where they
    /// share the key their members appointed (§18.4).
    node: BrokerId,
    clock: Arc<dyn rtk_env::Clock>,
    peer_heads: Mutex<BTreeMap<(BrokerId, OrgId), rtk_kt::FreshHead>>,
    /// Where the log of each peer's org is read while this broker runs.
    logs: Vec<(BrokerId, OrgId, crate::LogSource, rtk_net::Network)>,
    /// By the name each one keeps here ([`crate::partner_keys`]). So is everything below that is
    /// filed by peer.
    peers: BTreeMap<BrokerId, Peer>,
    /// The peers that stand in for another one whose spaces moved to them, with that one's name.
    stand_ins: BTreeMap<BrokerId, BrokerId>,
    /// The key changes of those peers.
    followed: Arc<PartnerKeys>,
    server: Arc<rustls::ServerConfig>,
    /// How to reach each peer. A replacement can use the lost server's name at another address.
    networks: BTreeMap<BrokerId, rtk_net::Network>,
    listen: SocketAddr,
    pub(crate) sessions: Arc<Sessions>,
    pub(crate) router: Arc<Router>,
    links: Mutex<BTreeMap<BrokerId, Link>>,
    next_id: AtomicU64,
    /// The questions waiting for an answer, with the peer asked. An entry leaves when its
    /// answer arrives, when its asker stops waiting (whatever the reason), or when the link to
    /// that peer goes down.
    pending: Mutex<HashMap<u64, Pending>>,
    rooms: BTreeMap<BrokerId, Room>,
    /// Located spaces: the next broker toward each one's sequencer, and the forwarding brokers
    /// beyond it.
    routes: Mutex<HashMap<SpaceId, (BrokerId, u8)>>,
    /// The devices whose requests this broker relays, by the next broker toward the sequencer.
    relayed: Mutex<HashMap<(BrokerId, DeviceAddress), Relay>>,
    /// Proxied sessions of peer-homed devices.
    proxied: Mutex<HashMap<DeviceAddress, Proxied>>,
    /// The home sessions of peers' devices, for as long as the link is up. At most [`RELAYS`] devices of each peer.
    homes: Mutex<HashMap<BrokerId, HashMap<DeviceAddress, Homes>>>,
    /// Only requests for the same device wait for its proxy's standing checks.
    creating: Mutex<HashMap<DeviceAddress, Weak<tokio::sync::Mutex<()>>>>,
    /// How many revocations were confirmed. A change wakes links following the applied revocation index.
    pub(crate) revocations: watch::Sender<u64>,
    /// Asks for the kept ones to be judged again.
    pub(crate) keys_changed: tokio::sync::Notify,
    /// The peers each homed device's session forwarded to, with that session.
    forwarded: Mutex<HashMap<DeviceAddress, BTreeMap<BrokerId, SessionId>>>,
    seen: Mutex<Seen>,
    /// The other members of this broker's cluster. They share its store, so none has a space that it
    /// does not know.
    cluster: OnceLock<BTreeSet<BrokerId>>,
    /// While a return from a partner waits for the majority: only the members of the own cluster
    /// link, and nothing passes but their agreement (§18.3, §19 step 4).
    members_only: std::sync::atomic::AtomicBool,
    enrollment_turn: AtomicU64,
}

/// Resolves only the configured peers' names, to their pinned addresses.
struct PeerDns(String, IpAddr);

impl rtk_net::Dns for PeerDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>> {
        let answer = (self.0 == host).then_some(self.1);
        Box::pin(async move {
            answer
                .map(|address| vec![address])
                .ok_or_else(|| rtk_net::Error::new(rtk_net::ErrorKind::Dns))
        })
    }
}

impl Federation {
    pub(crate) fn mirror_heads(&self) {
        for link in self
            .links
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            if link.ready.outgoing.load(Ordering::Acquire) {
                link.ready.offer.notify_one();
            }
        }
    }
    #[cfg(feature = "raft")]
    pub(crate) fn is_pinned(&self, peer: BrokerId) -> bool {
        self.peers.contains_key(&peer)
    }

    fn is_member(&self, peer: BrokerId) -> bool {
        self.cluster.get().is_some_and(|all| all.contains(&peer))
    }

    fn members_only(&self) -> bool {
        self.members_only.load(Ordering::Acquire)
    }

    /// Whether the links to `peer` carry the cluster's agreement and nothing else. Of the nodes that
    /// share a key only one serves, and the others know nothing that it does not.
    fn only_agrees(&self, peer: BrokerId) -> bool {
        self.node != self.id && self.is_member(peer)
    }

    /// The name this server has towards `peer`.
    fn own_id(&self, peer: BrokerId) -> BrokerId {
        if self.only_agrees(peer) {
            self.node
        } else {
            self.id
        }
    }

    /// Whether this broker peers with any other than the members of its own cluster.
    pub(crate) fn has_partners(&self) -> bool {
        let cluster = self.cluster.get();
        self.peers
            .keys()
            .any(|peer| cluster.is_none_or(|members| !members.contains(peer)))
    }

    /// The peers of this broker that share its store.
    #[cfg(feature = "raft")]
    pub(crate) fn set_cluster(&self, members: BTreeSet<BrokerId>) {
        let _ = self.cluster.set(members);
    }

    #[cfg(feature = "raft")]
    pub(crate) async fn raft_call(
        &self,
        peer: BrokerId,
        rpc: crate::raft::Rpc,
    ) -> Option<crate::raft::Answer> {
        let body = rtk_codec::to_vec(&rpc).ok()?;
        if body.len() > MAX_MESSAGE / 2 {
            return None;
        }
        match self
            .ask(peer, |id| PeerMessage::RaftRequest { id, body })
            .await
        {
            Ok(PeerMessage::RaftAnswer { body, .. }) => crate::wire::decode(&body).ok(),
            _ => None,
        }
    }
    /// Federation over `settings`, for the broker that signed `own_statement`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        settings: FederationSettings,
        clock: Arc<dyn rtk_env::Clock>,
        kt_max_staleness: DurationMs,
        sessions: Arc<Sessions>,
        router: Arc<Router>,
        own_statement: crate::wire::Forwarder,
        node: BrokerId,
        followed: Arc<PartnerKeys>,
        replaces: &[(VerifyingKey, VerifyingKey)],
    ) -> BrokerResult<Self> {
        let id = BrokerId::from_key(&own_statement.key);
        let config = |what: &str| BrokerError::Config(format!("federation: {what}"));
        let mut roots = Vec::new();
        let mut routes = BTreeMap::new();
        let mut peers = BTreeMap::new();
        let mut peer_heads = BTreeMap::new();
        let mut logs = Vec::new();
        for peer in settings.peers {
            if [id, node].contains(&peer.id()) {
                return Err(config("a broker cannot peer with itself"));
            }
            let name = followed.with(|known| known.name(&peer.key));
            for org in &peer.orgs {
                let kt = peer
                    .kt
                    .get(org)
                    .ok_or_else(|| BrokerError::refused(Outcome::PolicyInputStale))?;
                if let Some(head) = kt.starting(clock.now(), kt_max_staleness)? {
                    peer_heads.insert((name, *org), head);
                }
                if let Some(source) = &kt.source {
                    let network = source.network(clock.clone())?;
                    logs.push((name, *org, source.clone(), network));
                }
            }
            roots.extend(peer.roots.iter().cloned());
            let destination = rtk_net::Destination::parse(&peer.url())
                .map_err(|_| config("unusable peer name"))?;
            let mut policy = rtk_net::NetworkPolicy::default();
            policy
                .allowed_ports
                .insert((rtk_net::Protocol::Wss, peer.address.port()));
            policy
                .internal_destinations
                .push(rtk_net::InternalDestination {
                    origin: destination.origin().clone(),
                    addresses: [peer.address.ip()].into(),
                });
            routes.insert(
                name,
                (policy, PeerDns(peer.name.clone(), peer.address.ip())),
            );
            if peers.insert(name, peer).is_some() {
                return Err(config("two entries name the same server"));
            }
        }
        if roots.is_empty() {
            return Err(config("no peer CA configured"));
        }
        let mut stand_ins = BTreeMap::new();
        for (new, lost) in replaces {
            let [new, lost] = [new, lost].map(|key| followed.with(|known| known.name(key)));
            if !peers
                .get(&new)
                .is_some_and(|peer| peer.orgs.is_empty() && peer.handle_domains.is_empty())
            {
                return Err(config(
                    "a replacement homes nobody, so its entry names no orgs and no handle domains",
                ));
            }
            if new == lost || !peers.get(&lost).is_some_and(|peer| !peer.orgs.is_empty()) {
                return Err(config(
                    "`replaces` has to name the key of the lost server, whose entry stays",
                ));
            }
            stand_ins.insert(new, lost);
        }
        let server = rtk_net::tls::server_config(
            &settings.identity,
            Some(rtk_net::tls::TrustRoots::Private(roots.clone())),
            clock.clone(),
        )
        .map_err(|_| config("unusable TLS identity or peer CA"))?;
        let client = rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Private(roots),
            None,
            Some(&settings.identity),
            clock.clone(),
        )
        .map_err(|_| config("unusable TLS identity or peer CA"))?;
        let networks = routes
            .into_iter()
            .map(|(peer, (policy, dns))| {
                let network = rtk_net::Network::new(policy, Arc::new(dns), client.clone());
                (peer, network)
            })
            .collect();
        let rooms = peers.keys().map(|peer| (*peer, Room::new())).collect();
        Ok(Self {
            id,
            node,
            clock,
            own_statement,
            observed: Mutex::default(),
            peer_heads: Mutex::new(peer_heads),
            logs,
            peers,
            stand_ins,
            followed,
            server,
            networks,
            listen: settings.listen,
            sessions,
            router,
            links: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            rooms,
            routes: Mutex::new(HashMap::new()),
            relayed: Mutex::new(HashMap::new()),
            proxied: Mutex::new(HashMap::new()),
            homes: Mutex::new(HashMap::new()),
            creating: Mutex::default(),
            revocations: watch::Sender::new(0),
            keys_changed: tokio::sync::Notify::new(),
            forwarded: Mutex::new(HashMap::new()),
            seen: Mutex::new(Seen::default()),
            cluster: OnceLock::new(),
            members_only: Default::default(),
            enrollment_turn: AtomicU64::new(0),
        })
    }

    /// Whether `peer` is pinned to speak for `org` (it homes the org's principals, or relays
    /// for the broker that does, or took over spaces from it).
    pub(crate) fn speaks_for(&self, peer: BrokerId, org: OrgId) -> bool {
        let speaks = |peer| {
            self.peers
                .get(peer)
                .is_some_and(|pinned| pinned.orgs.contains(&org))
        };
        speaks(&peer) || self.stand_ins.get(&peer).is_some_and(speaks)
    }

    /// The keys that a completed admission can carry when `peer` shows it: its own, and those of
    /// the server whose spaces moved to it (§18.4). An admission outlives the move.
    pub(crate) fn admission_keys(&self, peer: BrokerId) -> Vec<VerifyingKey> {
        let mut keys = self.peer_line(peer);
        // A replacement can have been replaced itself, so the others count as well.
        if let Some(lost) = self.stand_ins.get(&peer) {
            for (other, _) in self.stand_ins.iter().filter(|(_, of)| *of == lost) {
                if *other != peer {
                    keys.extend(self.peer_line(*other));
                }
            }
            keys.extend(self.peer_line(*lost));
        }
        keys
    }

    /// Whether `org` is a partner's and no peer that speaks for it is linked.
    pub(crate) fn is_cut_off(&self, org: OrgId) -> bool {
        let peers = self.peers.keys();
        let mut links = peers
            .filter(|peer| self.speaks_for(**peer, org))
            .map(|peer| self.is_linked(*peer))
            .peekable();
        links.peek().is_some() && !links.any(|linked| linked)
    }

    /// The peer that homes `org`, if any.
    pub(crate) fn home_of(&self, org: OrgId) -> Option<BrokerId> {
        self.peers
            .iter()
            .find(|(_, peer)| peer.orgs.contains(&org))
            .map(|(id, _)| *id)
    }

    /// A routed question needs one destination. Overlapping pins neither select
    /// the first broker nor show that a name is absent from both logs.
    fn unique_route(&self, hosts: impl Fn(&Peer) -> bool) -> BrokerResult<Option<BrokerId>> {
        let mut routes = self.peers.iter().filter(|(_, peer)| hosts(peer));
        let first = routes.next().map(|(id, _)| *id);
        if routes.next().is_some() {
            return Err(BrokerError::refused(Outcome::TargetUnavailable));
        }
        Ok(first)
    }

    /// Pins for an organization are routes, not a choice of one authoritative log.
    pub(crate) fn homes(&self, org: OrgId) -> impl Iterator<Item = BrokerId> + '_ {
        self.peers
            .iter()
            .filter(move |(_, peer)| peer.orgs.contains(&org))
            .map(|(id, _)| *id)
    }

    /// The peer hosting the KT of a handle's domain, if any.
    pub(crate) fn kt_home(&self, handle: &str) -> BrokerResult<Option<BrokerId>> {
        let Some((_, domain)) = handle.rsplit_once('@') else {
            return Ok(None);
        };
        let domain = domain.to_ascii_lowercase();
        self.unique_route(|peer| peer.handle_domains.contains(&domain))
    }

    pub(crate) fn peer_key(&self, peer: BrokerId) -> Option<VerifyingKey> {
        let pinned = self.peers.get(&peer)?.key;
        Some(self.followed.with(|known| known.newest(pinned)))
    }

    /// Every pinned peer's signing key (for verifying their annotations).
    pub(crate) fn peer_keys(&self) -> impl Iterator<Item = VerifyingKey> + '_ {
        self.peers.keys().filter_map(|peer| self.peer_key(*peer))
    }

    /// The change that retired `key`, if a pinned peer once signed with it.
    pub(crate) fn change_from(&self, key: &VerifyingKey) -> Option<crate::keys::KeyChange> {
        let of_a_peer = self
            .peers
            .keys()
            .any(|peer| self.peer_line(*peer).contains(key));
        of_a_peer
            .then(|| self.followed.with(|known| known.change_from(key)))
            .flatten()
    }

    /// Every key `peer` was known by here, the one in use now last. For what the peer shows or
    /// kept from before its change, on its own authenticated link.
    pub(crate) fn peer_line(&self, peer: BrokerId) -> Vec<VerifyingKey> {
        self.peers.get(&peer).map_or_else(Vec::new, |pinned| {
            self.followed.with(|known| known.line(pinned.key))
        })
    }

    /// The ID that `peer` signs and is addressed with now.
    pub(crate) fn present_id(&self, peer: BrokerId) -> BrokerId {
        self.peer_key(peer)
            .map_or(peer, |key| BrokerId::from_key(&key))
    }

    /// The peer that uses the key `id` stands for now.
    pub(crate) fn named(&self, id: BrokerId) -> Option<BrokerId> {
        self.peers
            .keys()
            .copied()
            .find(|peer| self.present_id(*peer) == id)
    }

    /// Whether `id` names `peer`, by a key it uses or replaced.
    pub(crate) fn stands_for(&self, id: &BrokerId, peer: BrokerId) -> bool {
        *id == peer
            || self
                .peer_line(peer)
                .iter()
                .any(|key| BrokerId::from_key(key) == *id)
    }

    /// The changes that the other nodes of the own cluster made, as their operator named them here.
    pub(crate) fn member_changes(&self) -> Vec<crate::keys::KeyChange> {
        let known = self.followed.known();
        self.peers
            .iter()
            .filter(|(name, _)| self.is_member(**name))
            .flat_map(|(_, peer)| known.line(peer.key))
            .filter_map(|key| known.change_from(&key))
            .collect()
    }

    /// Follow what a partner showed of its key changes. The members of the own cluster are left
    /// out: their operator changes them together and names each step in `key_changes` of their entry
    /// (`rotate-node-keys`).
    pub(crate) async fn follow<P, J>(
        self: &Arc<Self>,
        shared: &Shared<P, J>,
        news: crate::KeyNews,
    ) -> BrokerResult<bool>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let federation = self.clone();
        let (now, staleness) = (shared.now(), shared.bounds.kt_max_staleness());
        crate::space::run_compute(shared, move || {
            federation
                .followed
                .follow(&news, &federation.entries(), now, staleness)
        })
        .await
    }

    /// What this server holds the partners' key changes against.
    fn entries(&self) -> Vec<crate::partner_keys::Entry<'_>> {
        let partners = self
            .peers
            .iter()
            .filter(|(name, _)| !self.is_member(**name));
        partners
            .map(|(name, peer)| crate::partner_keys::Entry {
                key: peer.key,
                logs: peer.kt.values().collect(),
                lost: self
                    .stand_ins
                    .get(name)
                    .and_then(|lost| self.peers.get(lost))
                    .map_or_else(Vec::new, |lost| lost.kt.values().collect()),
            })
            .collect()
    }

    fn link(&self, peer: BrokerId) -> Option<Link> {
        self.require_trust(peer).ok()?;
        self.links
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .filter(|link| link.ready.complete())
            .cloned()
    }

    pub(crate) fn require_trust(&self, peer: BrokerId) -> BrokerResult<()> {
        let pinned = self
            .peers
            .get(&peer)
            .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
        let heads = self.peer_heads.lock().unwrap_or_else(|e| e.into_inner());
        for org in &pinned.orgs {
            heads
                .get(&(peer, *org))
                .ok_or_else(|| BrokerError::refused(Outcome::PolicyInputStale))?
                .require_current(self.clock.now())
                .map_err(|_| BrokerError::refused(Outcome::PolicyInputStale))?;
        }
        Ok(())
    }

    pub(crate) fn checkpoint_input(
        &self,
        peer: BrokerId,
        org: OrgId,
    ) -> BrokerResult<(crate::PeerKt, rtk_kt::CheckpointNote)> {
        let mut pinned = self
            .peers
            .get(&peer)
            .and_then(|peer| peer.kt.get(&org))
            .cloned()
            .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
        pinned.log_key = self
            .followed
            .with(|known| known.newest_log(&pinned.log_key));
        let old = self
            .peer_heads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(peer, org))
            .map_or_else(
                || pinned.checkpoint.clone(),
                |head| head.checkpoint().clone(),
            );
        Ok((pinned, old))
    }

    pub(crate) fn update_checkpoint(
        &self,
        peer: BrokerId,
        org: OrgId,
        old: &rtk_kt::CheckpointNote,
        head: rtk_kt::FreshHead,
    ) -> BrokerResult<()> {
        head.require_current(self.clock.now())
            .map_err(|_| BrokerError::refused(Outcome::PolicyInputStale))?;
        let mut heads = self.peer_heads.lock().unwrap_or_else(|e| e.into_inner());
        // None yet: the one this broker was configured with is what it was read against.
        if heads
            .get(&(peer, org))
            .is_some_and(|head| head.checkpoint() != old)
        {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        heads.insert((peer, org), head);
        Ok(())
    }

    /// A revocation is about to be confirmed. From here on no link sends anything of its lower lanes
    /// before it (§18.6).
    pub(crate) fn confirmed_revocation(&self) {
        self.revocations.send_modify(|count| *count += 1);
    }

    /// Whether a link to `peer` is up.
    /// Whether a link to `peer` is up, also one that is still catching up.
    fn has_link(&self, peer: BrokerId) -> bool {
        let links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        links.contains_key(&peer)
    }

    pub(crate) fn is_linked(&self, peer: BrokerId) -> bool {
        self.link(peer).is_some()
    }

    /// A busy delivery pump may already be waiting for room on the ordinary
    /// lane. Offer the signed notice separately, with the same route ID.
    /// The regular subscription retains it for cursor replay in all cases.
    pub(crate) fn hurry_end(
        &self,
        recipient: crate::wire::Recipient,
        session: SessionId,
        item: &Arc<crate::hub::LiveItem>,
    ) {
        let proxied = self.proxied.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = proxied
            .get(&(recipient.principal, recipient.device))
            .filter(|p| p.session.id == session)
        {
            let _ = p.ends.try_send((recipient, item.clone()));
        }
    }

    /// Queue `message` for `peer`, waiting for room; false when there is
    /// no link.
    async fn send(&self, peer: BrokerId, message: PeerMessage) -> bool {
        match self.link(peer) {
            Some(link) => link.lane(&message).send(message).await.is_ok(),
            None => false,
        }
    }

    /// Queue `message` for `peer` on its ordinary lane if there is room (best effort).
    fn notify(&self, peer: BrokerId, message: PeerMessage) {
        if let Some(link) = self.link(peer) {
            let _ = link.normal.try_send(message);
        }
    }

    /// Tell the server that homes `org` that something waits for `devices`. Best effort: each finds
    /// it when it connects next (§16).
    pub(crate) fn wake(&self, org: OrgId, devices: Vec<DeviceAddress>) {
        for peer in self.homes(org) {
            self.notify(
                peer,
                PeerMessage::Wake {
                    devices: devices.clone(),
                },
            );
        }
    }

    /// Ask `peer` and wait for the answer: within one deadline for finding room, queueing the
    /// question and waiting for its answer. An error when there is no answer by then or the link goes
    /// down. It says whether the question may have left.
    async fn ask(
        &self,
        peer: BrokerId,
        build: impl FnOnce(u64) -> PeerMessage,
    ) -> Result<PeerMessage, Silence> {
        self.ask_with_visibility(peer, None, build).await
    }

    async fn ask_with_visibility(
        &self,
        peer: BrokerId,
        visibility: Option<crate::session::Visibility>,
        build: impl FnOnce(u64) -> PeerMessage,
    ) -> Result<PeerMessage, Silence> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let link = self.link(peer).ok_or(Silence::NotAsked)?;
        let question = build(id);
        let until = tokio::time::Instant::now() + ANSWER_WAIT;
        let room = self.rooms.get(&peer).ok_or(Silence::NotAsked)?;
        let found = tokio::time::timeout_at(until, async {
            let addition = match question {
                PeerMessage::ValidateAdmission { .. } => Some(room.additions.acquire().await),
                _ => None,
            };
            let other = match question {
                // The own cluster's agreement waits behind nothing that its devices ask for.
                #[cfg(feature = "raft")]
                PeerMessage::RaftRequest { .. } => return None,
                PeerMessage::Locate { .. } => None,
                _ => Some(room.others.acquire().await),
            };
            Some((addition, other, room.all.acquire().await))
        });
        let _room = found.await.map_err(|_| Silence::NotAsked)?;
        let (reply, answer) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                id,
                Pending {
                    peer,
                    reply,
                    visibility,
                },
            );
        // Forget the question however this ends, including when the asker is cancelled.
        let _forget = Forget {
            federation: self,
            id,
        };
        match tokio::time::timeout_at(until, link.normal.send(question)).await {
            Ok(Ok(())) => {}
            _ => return Err(Silence::NotAsked),
        }
        tokio::select! {
            result = tokio::time::timeout_at(until, answer) => match result {
                Ok(Ok(answer)) => Ok(answer),
                _ => Err(Silence::NoAnswer),
            },
            () = link.reset.cancelled() => Err(Silence::NoAnswer),
        }
    }

    fn answer(&self, peer: BrokerId, id: u64, message: PeerMessage) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.get(&id).is_some_and(|waiting| waiting.peer == peer)
            && let Some(Pending { reply, .. }) = pending.remove(&id)
        {
            let _ = reply.send(message);
        }
    }

    /// The peer through which this broker reaches `space`'s sequencer, asking every peer when it
    /// is not known. `target-unavailable` when none has it and one could not be asked: that one may.
    pub(crate) async fn locate(
        &self,
        space: SpaceId,
        wait: Duration,
    ) -> BrokerResult<Option<BrokerId>> {
        match self.locate_from(space, &[], wait).await {
            (Some((peer, _)), _) => Ok(Some(peer)),
            (None, true) => Ok(None),
            (None, false) => Err(BrokerError::refused(Outcome::TargetUnavailable)),
        }
    }

    /// The next broker toward `space`'s sequencer and the forwarding brokers beyond it, for a
    /// question that already passed through `path`: never one of those brokers, and the answer
    /// with the fewest forwarding brokers. With it, whether every peer asked has answered within
    /// `wait`; one of the own cluster need not.
    async fn locate_from(
        &self,
        space: SpaceId,
        path: &[BrokerId],
        wait: Duration,
    ) -> (Option<(BrokerId, u8)>, bool) {
        let known = self
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&space)
            .copied();
        // A lost server that comes back with an old copy of its stores still says that it has the
        // spaces that moved (§18.4). Where the one that stands in for it has them too, that one is meant.
        let replaced = |peer: BrokerId| self.stand_ins.values().any(|lost| *lost == peer);
        if let Some((peer, relays)) = known
            && !replaced(peer)
            && !path.iter().any(|id| self.stands_for(id, peer))
            && self.is_linked(peer)
        {
            return (Some((peer, relays)), true);
        }
        let mut asked = path.to_vec();
        asked.push(self.id);
        let queries = self
            .peers
            .keys()
            .copied()
            .filter(|peer| !self.only_agrees(*peer))
            .filter(|peer| !path.iter().any(|id| self.stands_for(id, *peer)))
            .map(|peer| {
                let shares = self.cluster.get().is_some_and(|all| all.contains(&peer));
                let path = asked.clone();
                async move {
                    let answer = tokio::time::timeout(
                        wait,
                        self.ask(peer, |id| PeerMessage::Locate { id, space, path }),
                    )
                    .await;
                    match answer {
                        Ok(Ok(PeerMessage::Located { relays, .. })) => {
                            Some(relays.map(|relays| (peer, relays)))
                        }
                        // It is not linked, or it did not say.
                        _ => shares.then_some(None),
                    }
                }
            });
        let mut queries: futures::stream::FuturesUnordered<_> = queries.collect();
        let mut all_answered = true;
        let mut found: Option<(BrokerId, u8)> = None;
        while let Some(answer) = queries.next().await {
            all_answered &= answer.is_some();
            if let Some(Some(way)) = answer {
                found = found
                    .into_iter()
                    .chain([way])
                    .min_by_key(|(peer, relays)| (*relays, replaced(*peer)));
            }
            // No way is shorter, so the others need not be waited for.
            if found.is_some_and(|(peer, relays)| relays == 0 && !replaced(peer)) {
                break;
            }
        }
        drop(queries);
        let Some(found) = found else {
            return (None, all_answered);
        };
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if routes.len() >= ROUTES {
            routes.clear();
        }
        routes.insert(space, found);
        (Some(found), all_answered)
    }

    /// Forget that `space` is reached through `peer` (its link failed it).
    fn forget_route(&self, space: SpaceId, peer: BrokerId) {
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if routes.get(&space).is_some_and(|(known, _)| *known == peer) {
            routes.remove(&space);
        }
    }

    /// Ask `space`'s sequencer about a webhook, for a question that already passed through `path`.
    pub(crate) async fn ask_hook(
        &self,
        space: SpaceId,
        path: &[BrokerId],
        route: Route,
        origin: Origin,
        question: crate::partner_hook::HookQuestion,
    ) -> BrokerResult<crate::partner_hook::HookFacts> {
        let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
        let (next, _) = self.locate_from(space, path, nested_wait(path)).await;
        // Each forwarding broker beyond the next one must get a hop to spend.
        let next = next
            .filter(|(_, relays)| *relays < route.hops_left)
            .map(|(next, _)| next)
            .ok_or_else(unavailable)?;
        self.require_trust(next).map_err(|_| unavailable())?;
        let origin = Box::new(origin);
        let asked = self
            .ask(next, |id| PeerMessage::HookQuestion {
                id,
                route,
                space,
                origin,
                question,
            })
            .await;
        match asked {
            Ok(PeerMessage::HookAnswer {
                answer: Ok(facts), ..
            }) => Ok(*facts),
            Ok(PeerMessage::HookAnswer {
                answer: Err(outcome),
                ..
            }) => {
                if outcome == Outcome::TargetUnavailable {
                    self.forget_route(space, next);
                }
                Err(BrokerError::refused(outcome))
            }
            _ => {
                self.forget_route(space, next);
                Err(unavailable())
            }
        }
    }

    /// Forward a frame of `session`'s device for `space` to `peer`, the next broker toward the
    /// space's sequencer; its answer.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn forward(
        &self,
        peer: BrokerId,
        space: SpaceId,
        session: &Session,
        frame: Frame,
        probationary: bool,
        authorities: Vec<rtk_identity::IdentityAuthorityKeyCertificate>,
        visibility: crate::session::Visibility,
    ) -> BrokerResult<Vec<Frame>> {
        // This says nothing about an earlier try of the same request, which the peer may have taken.
        self.require_trust(peer)
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        let device = session.caller.address();
        let route = Route::new(
            self.id,
            message_id(
                "ratatoskr.federation.request",
                &[
                    device.0.as_bytes(),
                    device.1.as_bytes(),
                    session.id.as_bytes(),
                    &frame.corr.to_be_bytes(),
                    &frame.encode()?,
                ],
            ),
        );
        let origin = Box::new(Origin {
            certificate: session.caller.certificate.clone(),
            credential: session.caller.credential.clone(),
            probationary,
            authorities,
            forwarders: Vec::new(),
        });
        self.forwarded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(device)
            .or_default()
            .insert(peer, session.id);
        let query = query_only(&frame);
        match self
            .ask_with_visibility(peer, Some(visibility), |id| PeerMessage::Request {
                id,
                route,
                space,
                session: session.id,
                origin,
                frame,
            })
            .await
        {
            Ok(PeerMessage::Response { frames, .. }) => {
                if frames.iter().any(out_of_reach) {
                    self.forget_route(space, peer);
                }
                Ok(frames)
            }
            other => {
                // The next request locates the space afresh, perhaps through another peer.
                self.forget_route(space, peer);
                Err(unanswered(other.err(), query))
            }
        }
    }

    /// A request of `device`'s home session `home` came from `peer`. What is cancelled once nothing more
    /// is to be done for that session: at once if it ended, or if a later one is known. With it, the
    /// session that this one follows, if that was still there. `None` when there is no room to remember
    /// the device.
    ///
    /// A home broker lets a device have one session at a time and sends the requests of each before those
    /// of the next, so the last one to appear is the living one.
    fn arrived(
        &self,
        peer: BrokerId,
        device: DeviceAddress,
        home: SessionId,
    ) -> Option<(CancellationToken, Option<SessionId>)> {
        let mut homes = self.homes.lock().unwrap_or_else(|e| e.into_inner());
        let homes = homes.entry(peer).or_default();
        if let Some(known) = homes.get_mut(&device) {
            if known.latest == home {
                return Some((known.over.clone(), None));
            }
            if known.earlier.contains(&home) {
                let over = CancellationToken::new();
                over.cancel();
                return Some((over, None));
            }
            let followed = (!known.over.is_cancelled()).then_some(known.latest);
            known.over.cancel();
            known.remember(known.latest);
            (known.latest, known.over) = (home, CancellationToken::new());
            return Some((known.over.clone(), followed));
        }
        if !has_room(homes) {
            return None;
        }
        let known = homes.entry(device).or_insert(Homes::new(home));
        Some((known.over.clone(), None))
    }

    /// `peer` says that `device`'s home session `home` ended. That stays known, for a request of it may
    /// still be on its way.
    fn left(&self, peer: BrokerId, device: DeviceAddress, home: SessionId) {
        let mut homes = self.homes.lock().unwrap_or_else(|e| e.into_inner());
        let homes = homes.entry(peer).or_default();
        if let Some(known) = homes.get_mut(&device) {
            match known.latest == home {
                true => known.over.cancel(),
                false => known.remember(home),
            }
        } else if has_room(homes) {
            let known = Homes::new(home);
            known.over.cancel();
            homes.insert(device, known);
        }
    }

    /// The relay of `device`'s requests toward `next`, if this broker relays them.
    fn relay_of(&self, next: BrokerId, device: DeviceAddress) -> Option<Relay> {
        self.relayed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(next, device))
            .copied()
    }

    /// End the relays of `device`'s home session `home` that pass through `peer`, on either
    /// side; the brokers on their other side, to hear of it.
    fn end_relays(&self, peer: BrokerId, device: DeviceAddress, home: SessionId) -> Vec<BrokerId> {
        let mut relayed = self.relayed.lock().unwrap_or_else(|e| e.into_inner());
        let mut others = Vec::new();
        relayed.retain(|(next, relayed_device), relay| {
            if *relayed_device != device || relay.home != home {
                return true;
            }
            if *next == peer {
                others.push(relay.from);
                false
            } else if relay.from == peer {
                others.push(*next);
                false
            } else {
                true
            }
        });
        others
    }

    pub(crate) fn pinned(&self) -> impl Iterator<Item = BrokerId> + '_ {
        self.peers.keys().copied()
    }

    /// Judge the peers' revocations that wait for a proof again, soon: an org's authority keys may
    /// have changed here.
    pub(crate) fn judge_unproven(&self) {
        self.keys_changed.notify_waiters();
    }

    /// Only a fully synchronized link may restart to recover from overflow.
    /// Capture its cancellation token so a later look cannot reset a replacement link.
    pub(crate) fn turned_away(
        &self,
        peer: BrokerId,
    ) -> Option<(crate::unproven::Look, tokio_util::sync::CancellationToken)> {
        let links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        let link = links.get(&peer)?;
        if !link.ready.complete() {
            return None;
        }
        Some((*link.ready.turned_away.get()?, link.reset.clone()))
    }

    /// The orgs that `peer` speaks for.
    pub(crate) fn orgs_of(&self, peer: BrokerId) -> impl Iterator<Item = OrgId> + '_ {
        let pinned = self.peers.get(&peer);
        pinned
            .into_iter()
            .flat_map(|peer| peer.orgs.iter().copied())
    }

    /// A homed device's session ended: its proxied sessions at peers end too.
    pub(crate) fn session_ended(&self, device: DeviceAddress, session: SessionId) {
        let peers: Vec<BrokerId> = {
            let mut forwarded = self.forwarded.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = forwarded.get_mut(&device) else {
                return;
            };
            let peers = entry
                .iter()
                .filter(|(_, home)| **home == session)
                .map(|(peer, _)| *peer)
                .collect();
            entry.retain(|_, home| *home != session);
            if entry.is_empty() {
                forwarded.remove(&device);
            }
            peers
        };
        for peer in peers {
            self.notify(peer, PeerMessage::Ended { device, session });
        }
    }

    /// The home session of `device` that forwarded to `peer`, if any.
    fn forwarded_session(&self, device: DeviceAddress, peer: BrokerId) -> Option<SessionId> {
        self.forwarded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device)
            .and_then(|peers| peers.get(&peer))
            .copied()
    }

    // Only relay statements may extend the disclosure. They never extend
    // the peer trust set. The home broker is already named by the roster.
    pub(crate) fn observe(
        &self,
        space: SpaceId,
        route: &Route,
        via: &[crate::wire::Forwarder],
    ) -> bool {
        if via.len() + 1 != route.path.len()
            || via
                .iter()
                .zip(route.path.iter().skip(1))
                .any(|(operator, id)| {
                    BrokerId::from_key(&operator.key) != *id
                        || operator.statement.verify(&operator.key).is_err()
                        || !rtk_codec::to_vec(operator).is_ok_and(|bytes| bytes.len() <= 16 * 1024)
                })
        {
            return false;
        }
        if via.is_empty() {
            return true;
        }
        let mut seen = self.observed.lock().unwrap_or_else(|e| e.into_inner());
        if seen.spaces.len() >= ROUTES && !seen.spaces.contains_key(&space) {
            return false;
        }
        for operator in via {
            let id = BrokerId::from_key(&operator.key);
            if seen.operators.len() >= 1024 && !seen.operators.contains_key(&id) {
                return false;
            }
            let ids = seen.spaces.entry(space).or_default();
            if ids.len() >= 32 && !ids.contains(&id) {
                return false;
            }
            ids.insert(id);
            seen.operators.insert(id, operator.clone());
        }
        true
    }

    pub(crate) fn forwarders(&self, space: SpaceId) -> crate::wire::Forwarders {
        let seen = self.observed.lock().unwrap_or_else(|e| e.into_inner());
        crate::wire::Forwarders {
            operators: seen
                .spaces
                .get(&space)
                .into_iter()
                .flatten()
                .filter_map(|id| seen.operators.get(id).cloned())
                .collect(),
        }
    }

    /// The pinned peers' broker keys and the orgs each homes.
    pub(crate) fn directory(&self) -> crate::wire::PeerDirectory {
        crate::wire::PeerDirectory {
            peers: self
                .peers
                .values()
                .zip(self.peer_keys())
                .map(|(peer, key)| crate::wire::PeerKey {
                    key,
                    orgs: peer.orgs.iter().copied().collect(),
                })
                .collect(),
        }
    }

    /// Ask `peer`, which homes `principal`, for a page of its identity journal after `after`,
    /// for `reader`, a member of `space` this broker sequences, with what admitted the
    /// principal's devices to the space (`evidence`): the page, the outcome `peer` refuses it
    /// with, or `target-unavailable` when there is no answer or it does not home the principal.
    pub(crate) async fn journal_read(
        &self,
        peer: BrokerId,
        principal: rtk_types::PrincipalId,
        after: u64,
        space: SpaceId,
        reader: rtk_types::PrincipalId,
        admissions: Vec<rtk_proto::Signed<crate::identity_admission::AdmissionReceipt>>,
    ) -> BrokerResult<crate::wire::IdentityLog> {
        let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
        self.require_trust(peer).map_err(|_| unavailable())?;
        match self
            .ask(peer, |id| PeerMessage::AdmittedJournalRead {
                id,
                principal,
                after,
                space,
                reader,
                admissions,
            })
            .await
        {
            Ok(PeerMessage::Journal {
                page: Some(page), ..
            }) => Ok(*page),
            Ok(PeerMessage::Journal {
                refused: Some(outcome),
                ..
            }) => Err(BrokerError::refused(outcome)),
            _ => Err(unavailable()),
        }
    }

    /// The home must confirm the sender as for a proxied session. Only a
    /// correlated answer on the authenticated link to that home counts.
    pub(crate) async fn check_relay(
        &self,
        certificate: Signed<DeviceCertificate>,
        credential: Signed<PrincipalCredential>,
    ) -> BrokerResult<bool> {
        let peer = self
            .unique_route(|peer| peer.orgs.contains(&credential.statement.org))?
            .ok_or_else(|| BrokerError::refused(Outcome::TargetUnavailable))?;
        match self
            .ask(peer, |id| PeerMessage::CheckRelay {
                id,
                certificate: Box::new(certificate),
                credential: Box::new(credential),
            })
            .await
        {
            Ok(PeerMessage::RelayChecked { probationary, .. }) => {
                probationary.ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))
            }
            _ => Err(BrokerError::refused(Outcome::TargetUnavailable)),
        }
    }

    pub(crate) async fn shared_membership(
        &self,
        peer: BrokerId,
        space: SpaceId,
        caller: &crate::Caller,
        recipient: rtk_types::PrincipalId,
        home: &[VerifyingKey],
    ) -> BrokerResult<()> {
        // The device names the sequencer by a key it may have replaced since.
        let peer = self
            .pinned()
            .find(|pinned| self.stands_for(&peer, *pinned))
            .ok_or_else(BrokerError::not_found)?;
        let question = SharedMembership {
            home: self.id,
            sequencer: self.present_id(peer),
            space,
            sender: caller.address(),
            key: caller.key,
            recipient,
            nonce: crate::session::random(),
        };
        let denied = BrokerError::not_found;
        let key = self.peer_key(peer).ok_or_else(denied)?;
        let answer = self
            .ask(peer, |id| PeerMessage::CheckMembership {
                id,
                question: Box::new(question.clone()),
            })
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        let PeerMessage::MembershipChecked {
            proof: Some(proof), ..
        } = answer
        else {
            return Err(denied());
        };
        self.require_trust(peer)?;
        let MembershipProof {
            attestation,
            admission,
        } = *proof;
        if attestation.verify(&key)? != &question {
            return Err(denied());
        }
        crate::identity_admission::permits(
            &admission,
            home,
            &self.admission_keys(peer),
            recipient,
            space,
        )
    }

    pub(crate) async fn validate_admission(
        &self,
        org: OrgId,
        certificate: rtk_proto::Signed<rtk_proto::DeviceCertificate>,
        permission: rtk_proto::Signed<crate::identity_admission::JournalPermission>,
    ) -> BrokerResult<rtk_proto::Signed<crate::identity_admission::ValidatedAdmission>> {
        let mut answers: futures::stream::FuturesUnordered<_> = self
            .homes(org)
            .map(|peer| self.ask_admission(peer, org, &certificate, &permission))
            .collect();
        let mut refusal = BrokerError::not_found();
        while let Some(answer) = answers.next().await {
            match answer {
                Ok(proof) => return Ok(proof),
                Err(BrokerError::Refused(Outcome::NotFound)) => {}
                Err(error) => refusal = error,
            }
        }
        Err(refusal)
    }

    async fn ask_admission(
        &self,
        peer: BrokerId,
        org: OrgId,
        certificate: &rtk_proto::Signed<rtk_proto::DeviceCertificate>,
        permission: &rtk_proto::Signed<crate::identity_admission::JournalPermission>,
    ) -> BrokerResult<rtk_proto::Signed<crate::identity_admission::ValidatedAdmission>> {
        let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
        self.require_trust(peer).map_err(|_| unavailable())?;
        match self
            .ask(peer, |id| PeerMessage::ValidateAdmission {
                id,
                certificate: Box::new(certificate.clone()),
                permission: Box::new(permission.clone()),
            })
            .await
        {
            Ok(PeerMessage::AdmissionValidated {
                validation: Some(validation),
                ..
            }) if &validation.statement.certificate == certificate
                && &validation.statement.permission == permission =>
            {
                let key = self.peer_key(peer).ok_or_else(BrokerError::not_found)?;
                validation.verify(&key)?.check_home(org)?;
                Ok(*validation)
            }
            Ok(_) => Err(BrokerError::not_found()),
            // Nobody decided anything, so the device may ask again.
            Err(_) => Err(unavailable()),
        }
    }

    /// Split one bounded page across cluster nodes, rotating the first slot so a
    /// busy node cannot starve another. Answers go only to the node that asked.
    pub(crate) async fn enrollment(
        &self,
        relay: &crate::enrollment_relay::Relay,
        exchange: crate::wire::EnrollmentExchange,
    ) -> BrokerResult<Vec<crate::wire::EnrollmentRequest>> {
        use crate::enrollment_relay::{MAX_BODY, PAGE};
        let org = exchange.access.authority.org;
        let Some(cluster) = self.cluster.get().filter(|_| self.node == self.id) else {
            return relay.exchange(self.id, org, exchange.answers, PAGE);
        };
        if exchange.answers.len() > PAGE
            || exchange
                .answers
                .iter()
                .any(|answer| answer.body.len() > MAX_BODY || !cluster.contains(&answer.broker))
        {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let mut polls = BTreeMap::new();
        let start = self.enrollment_turn.fetch_add(1, Ordering::Relaxed) as usize % cluster.len();
        for node in cluster.iter().cycle().skip(start).take(PAGE) {
            let (limit, _) = polls.entry(*node).or_insert((0u8, Vec::new()));
            *limit += 1;
        }
        for answer in exchange.answers {
            polls.entry(answer.broker).or_default().1.push(answer);
        }
        let (limit, answers) = polls.remove(&self.id).unwrap_or_default();
        let mut page = relay.exchange(self.id, org, answers, usize::from(limit))?;
        let remote = polls.into_iter().map(|(peer, (limit, answers))| {
            let exchange = Box::new(crate::wire::EnrollmentExchange {
                access: exchange.access.clone(),
                answers,
            });
            async move {
                let reply = self.ask(peer, |id| PeerMessage::EnrollmentPoll {
                    id,
                    exchange,
                    limit,
                });
                // Leave time for the authority to answer even with a silent node.
                match tokio::time::timeout(Duration::from_secs(2), reply).await {
                    Ok(Ok(PeerMessage::EnrollmentRequests { requests, .. }))
                        if requests.len() <= usize::from(limit)
                            && requests
                                .iter()
                                .all(|r| r.broker == peer && r.body.len() <= MAX_BODY) =>
                    {
                        requests
                    }
                    _ => Vec::new(),
                }
            }
        });
        for requests in futures::future::join_all(remote).await {
            page.extend(requests);
        }
        Ok(page)
    }

    /// Resolve a handle through the KT of the peer hosting its domain.
    pub(crate) async fn lookup(
        &self,
        peer: BrokerId,
        identifier: LookupIdentifier,
    ) -> BrokerResult<Option<Vec<u8>>> {
        match self
            .ask(peer, |id| PeerMessage::Lookup { id, identifier })
            .await
        {
            Ok(PeerMessage::Found { response, .. }) => Ok(response),
            _ => Err(BrokerError::refused(Outcome::TargetUnavailable)),
        }
    }
}

/// What this broker may have open at one peer: as much as the peer works on at once, for past that it
/// answers nothing. Further questions wait for room, so a silent peer holds up only its own.
struct Room {
    fetch: Semaphore,
    page: Arc<Semaphore>,
    checkpoint: Arc<Semaphore>,
    reply: Arc<Semaphore>,
    /// Only one link may use the peer's session tables, through the end of cleanup.
    serving: tokio::sync::Mutex<()>,
    latest: Mutex<CancellationToken>,
    all: Semaphore,
    /// All but [`PeerMessage::Locate`] ([`OTHERS`]).
    others: Semaphore,
    /// Of those, [`PeerMessage::ValidateAdmission`] ([`ADDITIONS`]).
    additions: Semaphore,
}

impl Room {
    fn new() -> Self {
        Self {
            serving: tokio::sync::Mutex::new(()),
            latest: Mutex::new(CancellationToken::new()),
            fetch: Semaphore::new(1),
            page: Arc::new(Semaphore::new(1)),
            checkpoint: Arc::new(Semaphore::new(1)),
            reply: Arc::new(Semaphore::new(1)),
            all: Semaphore::new(IN_FLIGHT),
            others: Semaphore::new(OTHERS),
            additions: Semaphore::new(ADDITIONS),
        }
    }
}

/// Why a peer's answer to a question is missing.
enum Silence {
    /// The question never left.
    NotAsked,
    /// It may have arrived.
    NoAnswer,
}

/// Whether the answer says that the space can't be reached that way. The peer may have lost it, as after
/// a restore, so the next request asks where it is.
fn out_of_reach(answer: &Frame) -> bool {
    answer
        .open::<rtk_proto::Refused>()
        .is_ok_and(|refused| refused.outcome == Outcome::TargetUnavailable)
}

fn query_only(frame: &Frame) -> bool {
    crate::session::only_asks(frame.cap.as_str(), &frame.op)
        || crate::session::is_read(frame.cap.as_str(), &frame.op)
}

/// What a device hears of a request without an answer. A forwarded change may already have
/// taken effect (§10.1, §19).
fn unanswered(silence: Option<Silence>, query: bool) -> BrokerError {
    BrokerError::refused(match silence {
        Some(Silence::NotAsked) => Outcome::TargetUnavailable,
        _ if !query => Outcome::OutcomeUnknown { reason: None },
        _ => Outcome::TargetUnavailable,
    })
}

/// Removes a question from the pending table when its asker stops waiting.
struct Forget<'a> {
    federation: &'a Federation,
    id: u64,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        self.federation
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

/// A peer asked for more at one time than it may. It waits for the answer until its own limit.
fn too_many_questions(peer: BrokerId) {
    note!(
        Refused,
        Step::Network,
        "a peer has too many questions open; this one stays unanswered",
        peer
    );
}

/// Send `message` on the link; false when that fails or the link is reset first (a write blocked
/// on a peer that stopped reading still ends with a reset, or at shutdown). Both ends may be
/// writing more than the socket buffers hold, so the heartbeat in the link loop cannot enforce
/// this deadline. A timed-out, possibly partial frame ends the link; it is never reused.
async fn send_or_reset(
    wire: &mut Wire,
    message: &PeerMessage,
    reset: &tokio_util::sync::CancellationToken,
) -> bool {
    tokio::select! {
        sent = tokio::time::timeout(HEARTBEAT, wire.send(message)) => matches!(sent, Ok(Ok(()))),
        () = reset.cancelled() => false,
    }
}

/// A local marker in the same FIFO as the frames it covers. Only frames go on the wire.
#[allow(clippy::large_enum_variant)] // Keep the bounded queue's frames inline.
pub(crate) enum Priority {
    Frame(PeerMessage),
    Through(u64),
}

struct Outbound {
    authority: mpsc::Receiver<Priority>,
    ends: mpsc::Receiver<PeerMessage>,
    normal: mpsc::Receiver<PeerMessage>,
    mirror: mpsc::Receiver<PeerMessage>,
    through: u64,
}

impl Outbound {
    /// One poll chooses at most one frame. A marker gives waiting traffic a turn
    /// before another node's next pass, unless a local confirmation still waits.
    async fn next(&mut self, confirmed: &watch::Sender<u64>, ready: bool) -> Option<PeerMessage> {
        use std::task::Poll::{Pending, Ready};
        std::future::poll_fn(|cx| {
            let marker = match self.authority.poll_recv(cx) {
                Ready(Some(Priority::Frame(frame))) => return Ready(Some(frame)),
                Ready(Some(Priority::Through(count))) => {
                    self.through = count;
                    true
                }
                _ => false,
            };
            // Linearize taking the frame with confirmation. Nothing is held
            // across a wait, encoding, or the socket write.
            let count = confirmed.borrow();
            if ready && self.through >= *count {
                for lane in [&mut self.ends, &mut self.normal, &mut self.mirror] {
                    if let Ready(Some(frame)) = lane.poll_recv(cx) {
                        return Ready(Some(frame));
                    }
                }
            }
            // After consuming a marker poll the FIFO again, even if no lane was ready.
            if marker { Ready(None) } else { Pending }
        })
        .await
    }
}

/// Check a route header of a message `from` a peer: it names the peer last, has hops left,
/// never already passed through this broker, and is not over-long.
fn route_ok(federation: &Federation, route: &Route, from: BrokerId) -> bool {
    route.hops_left > 0
        && route
            .path
            .last()
            .is_some_and(|last| federation.stands_for(last, from))
        && route.path.len() <= MAX_PATH
        && !route.path.contains(&federation.id)
}

// ---------------------------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------------------------

/// Either end of a link's WebSocket.
enum Wire {
    Out(Box<rtk_net::WebSocket>),
    In(Box<tokio_tungstenite::WebSocketStream<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>>),
}

impl Wire {
    async fn send(&mut self, message: &PeerMessage) -> BrokerResult<()> {
        let bytes = message.encode()?;
        let failed = |_| BrokerError::Failed("federation link write");
        match self {
            Wire::Out(ws) => ws
                .send(
                    Message::Binary(bytes.into()),
                    rtk_net::SendProgress::default(),
                )
                .await
                .map_err(failed),
            Wire::In(ws) => ws
                .send(Message::Binary(bytes.into()))
                .await
                .map_err(|_| BrokerError::Failed("federation link write")),
        }
    }

    /// The next message; `None` when the link ended.
    async fn recv(&mut self) -> Option<(PeerMessage, usize)> {
        loop {
            let message = match self {
                Wire::Out(ws) => ws.receive().await.ok().flatten(),
                Wire::In(ws) => ws.next().await.and_then(Result::ok),
            }?;
            match message {
                Message::Binary(bytes) => {
                    return Some((PeerMessage::decode(&bytes).ok()?, bytes.len()));
                }
                Message::Close(_) => return None,
                _ => {}
            }
        }
    }
}

fn link_limits() -> rtk_net::Limits {
    rtk_net::Limits {
        absolute: DurationMs::from_millis(HEARTBEAT.as_millis() as u64 * 6),
        connect_tls: DurationMs::from_secs(10),
        request_bytes: MAX_MESSAGE,
        response_bytes: MAX_MESSAGE,
        ..rtk_net::Limits::default()
    }
}

/// Bind the peer listener (before any broker task starts).
pub(crate) async fn bind(
    federation: &Federation,
) -> BrokerResult<(rtk_ipc::Listening, SocketAddr)> {
    let listener = rtk_ipc::listen(federation.listen)
        .await
        .map_err(|e| BrokerError::Config(format!("cannot listen for peers: {e}")))?;
    let local = listener.address;
    Ok((listener, local))
}

/// Link the members of the own cluster for their agreement alone, before this broker serves.
/// [`start`] opens the links for everything else.
pub(crate) fn link_members<P, J>(shared: &Arc<Shared<P, J>>, listener: rtk_ipc::Listening)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(federation) = shared.federation.clone() else {
        return;
    };
    federation.members_only.store(true, Ordering::Release);
    shared.tracker.spawn(accept(shared.clone(), listener));
    dial_higher(shared, &federation, |peer| federation.is_member(peer));
}

/// This broker dials each peer with a higher ID.
fn dial_higher<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Federation,
    chosen: impl Fn(BrokerId) -> bool,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Who dials goes by the IDs in both configurations. A server that changed its keys has an ID
    // that its partner may not know yet, so it dials whoever has not dialed it ([`dial`]).
    let changed = !shared.keys.line().is_empty();
    for (peer, pinned) in &federation.peers {
        let changed = changed && !federation.only_agrees(*peer);
        if (changed || federation.own_id(*peer) < pinned.id()) && chosen(*peer) {
            shared.tracker.spawn(dial(shared.clone(), *peer));
        }
    }
}

/// Serve the peer listener and start the dialers. No `listener`: [`link_members`] has it.
pub(crate) fn start<P, J>(shared: &Arc<Shared<P, J>>, listener: Option<rtk_ipc::Listening>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(federation) = shared.federation.clone() else {
        return;
    };
    let linked = listener.is_none();
    if let Some(listener) = listener {
        shared.tracker.spawn(accept(shared.clone(), listener));
    } else {
        federation.members_only.store(false, Ordering::Release);
        // What came meanwhile was passed over, so each link begins anew.
        for (_, room) in federation
            .rooms
            .iter()
            .filter(|(peer, _)| federation.is_member(**peer) && !federation.only_agrees(**peer))
        {
            room.latest
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cancel();
        }
    }
    for peer in federation.pinned() {
        shared.tracker.spawn(crate::unproven::run(
            shared.clone(),
            federation.clone(),
            peer,
        ));
    }
    for (peer, org, source, network) in &federation.logs {
        shared.tracker.spawn(crate::peer_trust::watch(
            shared.clone(),
            *peer,
            *org,
            source.clone(),
            network.clone(),
        ));
    }
    dial_higher(shared, &federation, |peer| {
        !linked || !federation.is_member(peer)
    });
}

/// Inbound connections the peer listener holds at once for each pinned peer: its link, plus
/// room for a reconnect racing the old link's end. Every connection takes a place before any TLS
/// work and keeps it for its life; past the bound a connection is closed at once.
const INBOUND_PER_PEER: usize = 4;

async fn accept<P, J>(shared: Arc<Shared<P, J>>, listener: rtk_ipc::Listening)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let peers = shared
        .federation
        .as_ref()
        .map_or(0, |federation| federation.peers.len());
    let permits = Arc::new(Semaphore::new(INBOUND_PER_PEER * peers.max(1)));
    let mut door = crate::server::Door::default();
    loop {
        let accepted = tokio::select! {
            accepted = listener.socket.accept() => accepted,
            () = shared.cancel.cancelled() => return,
        };
        let Some((tcp, _)) = door.accepted(accepted) else {
            continue;
        };
        let permit = permits.clone().try_acquire_owned().ok();
        door.full(permit.is_none());
        let Some(permit) = permit else {
            drop(tcp);
            continue;
        };
        let shared = shared.clone();
        let tracker = shared.tracker.clone();
        tracker.spawn(async move {
            let _permit = permit;
            if let Err(error) = inbound(shared, tcp).await {
                note!(
                    Debug,
                    Step::Network,
                    "peer connection ended",
                    outcome = error.outcome(),
                    development_detail = rtk_env::log::causes(&error)
                );
            }
        });
    }
}

/// An inbound peer connection: TLS with a required client certificate, then the WebSocket
/// upgrade on `/v1/federation`, then the hello exchange.
async fn inbound<P, J>(shared: Arc<Shared<P, J>>, tcp: tokio::net::TcpStream) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(federation) = shared.federation.clone() else {
        return Ok(());
    };
    let deadline = Duration::from_millis(shared.limits.handshake_timeout_ms);
    let acceptor = tokio_rustls::TlsAcceptor::from(federation.server.clone());
    // Everything before the link runs is bounded by the handshake deadline and ends at
    // shutdown.
    let cancel = &shared.cancel;
    let tls = within(cancel, deadline, "peer TLS deadline", acceptor.accept(tcp))
        .await?
        .map_err(|_| BrokerError::Failed("peer TLS handshake"))?;
    let mut exporter = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut exporter, crate::server::EXPORTER_LABEL, None)
        .map_err(|_| BrokerError::Failed("TLS exporter"))?;
    let (upgraded_tx, upgraded_rx) = oneshot::channel();
    let upgraded_tx = Arc::new(Mutex::new(Some(upgraded_tx)));
    let service =
        hyper::service::service_fn(move |mut request: http::Request<hyper::body::Incoming>| {
            let upgraded_tx = upgraded_tx.clone();
            async move {
                let key = request
                    .headers()
                    .get(http::header::SEC_WEBSOCKET_KEY)
                    .cloned();
                let mut response = match (request.uri().path(), key) {
                    ("/v1/federation", Some(key)) => {
                        let upgrade = hyper::upgrade::on(&mut request);
                        if let Some(tx) =
                            upgraded_tx.lock().unwrap_or_else(|e| e.into_inner()).take()
                        {
                            let _ = tx.send(upgrade);
                        }
                        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                            key.as_bytes(),
                        );
                        let mut response =
                            http::Response::new(http_body_util::Full::new(bytes::Bytes::new()));
                        *response.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
                        let headers = response.headers_mut();
                        headers.insert(
                            http::header::UPGRADE,
                            http::HeaderValue::from_static("websocket"),
                        );
                        headers.insert(
                            http::header::CONNECTION,
                            http::HeaderValue::from_static("Upgrade"),
                        );
                        if let Ok(accept) = http::HeaderValue::from_str(&accept) {
                            headers.insert(http::header::SEC_WEBSOCKET_ACCEPT, accept);
                        }
                        response
                    }
                    _ => {
                        let mut response = http::Response::new(http_body_util::Full::new(
                            bytes::Bytes::from_static(b"not-found"),
                        ));
                        *response.status_mut() = http::StatusCode::NOT_FOUND;
                        response
                    }
                };
                rtk_net::tls::insert_hsts(response.headers_mut());
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Network,
                    "applied strict transport security to peer response",
                    upgraded = response.status() == http::StatusCode::SWITCHING_PROTOCOLS
                );
                Ok::<_, std::convert::Infallible>(response)
            }
        });
    let connection = hyper::server::conn::http1::Builder::new()
        .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
        .with_upgrades();
    // Hyper finishes this connection when it hands the socket to the upgrade. Keep the
    // future here so timeout, shutdown and errors drop the socket before the inbound
    // task releases its admission permit; a spawned connection would outlive that permit.
    let upgraded = within(cancel, deadline, "peer upgrade deadline", async move {
        connection
            .await
            .map_err(|_| BrokerError::Failed("peer HTTP connection"))?;
        upgraded_rx
            .await
            .map_err(|_| BrokerError::Failed("peer upgrade"))?
            .await
            .map_err(|_| BrokerError::Failed("peer upgrade"))
    })
    .await??;
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .read_buffer_size(rtk_net::WEBSOCKET_READ_BUFFER_BYTES)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        hyper_util::rt::TokioIo::new(upgraded),
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        Some(config),
    )
    .await;
    let mut wire = Wire::In(Box::new(ws));
    let hello = within(cancel, deadline, "peer hello deadline", wire.recv()).await?;
    let (hello, fetch) = match hello {
        Some((PeerMessage::Hello(hello), _)) => (hello, false),
        Some((PeerMessage::FetchJournals(hello), _)) => (hello, true),
        _ => return Err(BrokerError::refused(Outcome::SignatureInvalid)),
    };
    let peer = check_hello(&shared, &federation, &hello, exporter).await?;
    if federation.members_only() && (fetch || !federation.is_member(peer)) {
        return Err(BrokerError::refused(Outcome::TargetUnavailable));
    }
    if fetch && federation.only_agrees(peer) {
        return Err(BrokerError::refused(Outcome::TargetUnavailable));
    }
    let reply = PeerMessage::Hello(sign_hello(&shared, &federation, peer, exporter)?);
    if fetch {
        let room = federation
            .rooms
            .get(&peer)
            .ok_or_else(BrokerError::not_found)?;
        let _slot = room
            .fetch
            .try_acquire()
            .map_err(|_| BrokerError::Failed("partner fetch in progress"))?;
        within(
            cancel,
            HEARTBEAT,
            "partner reply deadline",
            wire.send(&reply),
        )
        .await??;
        let file = crate::mirror::path(&shared.mirror_directory, peer);
        return tokio::select! {
            result=serve_copy(&shared,&federation,peer,file,wire)=>result,
            ()=cancel.cancelled()=>Ok(()),
        };
    }
    wire.send(&reply).await?;
    run_link(shared, peer, wire).await;
    Ok(())
}

/// Run one handshake step within `deadline`, ending it at shutdown.
async fn within<T>(
    cancel: &tokio_util::sync::CancellationToken,
    deadline: Duration,
    what: &'static str,
    step: impl Future<Output = T>,
) -> BrokerResult<T> {
    tokio::select! {
        done = tokio::time::timeout(deadline, step) => done.map_err(|_| BrokerError::Failed(what)),
        () = cancel.cancelled() => Err(BrokerError::Failed("shutting down")),
    }
}

fn sign_hello<P, J>(
    shared: &Shared<P, J>,
    federation: &Federation,
    peer: BrokerId,
    exporter: [u8; 32],
) -> BrokerResult<Signed<PeerHello>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (key, key_changes) = if federation.only_agrees(peer) {
        (shared.keys.node_signing(), Vec::new())
    } else {
        (shared.keys.signing(), crate::KeyNews::of(shared)?)
    };
    Ok(Signed::sign(
        PeerHello {
            from: federation.own_id(peer),
            to: federation.present_id(peer),
            exporter,
            at: shared.now(),
            key_changes,
        },
        key,
    )?)
}

/// The peer that a hello is from, by its name here. It signs with the key it uses now, on this
/// connection, for this broker, and recently. One that uses a newer key than this broker knows has
/// to show that both keys signed the change.
async fn check_hello<P, J>(
    shared: &Shared<P, J>,
    federation: &Arc<Federation>,
    hello: &Signed<PeerHello>,
    exporter: [u8; 32],
) -> BrokerResult<BrokerId>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let news = verify_hello(
        federation,
        hello,
        exporter,
        &shared.keys,
        shared.now(),
        shared.limits.replay_window_ms,
    )?;
    if let Some(news) = news {
        federation.follow(shared, news).await?;
    }
    named_and_trusted(federation, hello)
}

fn named_and_trusted(federation: &Federation, hello: &Signed<PeerHello>) -> BrokerResult<BrokerId> {
    let peer = federation
        .named(hello.statement.from)
        .ok_or_else(|| BrokerError::refused(Outcome::SignatureInvalid))?;
    federation.require_trust(peer)?;
    Ok(peer)
}

/// Check everything about a hello but whom its key belongs to, where this broker does not know
/// that key yet. Then the changes that have to lead there are the answer.
fn verify_hello(
    federation: &Federation,
    hello: &Signed<PeerHello>,
    exporter: [u8; 32],
    own: &crate::BrokerKeys,
    now: rtk_types::Timestamp,
    window: u64,
) -> BrokerResult<Option<crate::KeyNews>> {
    let refused = || BrokerError::refused(Outcome::SignatureInvalid);
    let from = hello.statement.from;
    let (key, news) = match federation.named(from) {
        Some(peer) => (federation.peer_key(peer).ok_or_else(refused)?, None),
        None if hello.statement.key_changes.is_empty() => {
            if federation
                .peers
                .keys()
                .any(|peer| federation.stands_for(&from, *peer))
            {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Broker,
                    "refused a partner server under a key it had replaced, it needs its present broker.seed back"
                );
            }
            return Err(refused());
        }
        None => {
            let news = crate::KeyNews::decode(&hello.statement.key_changes)?;
            let key = news
                .line
                .last()
                .filter(|key| BrokerId::from_key(key) == from)
                .ok_or_else(refused)?;
            (key, Some(news))
        }
    };
    let statement = hello.verify(&key).map_err(|_| refused())?;
    let skew = if statement.at > now {
        statement.at.saturating_since(now)
    } else {
        now.saturating_since(statement.at)
    };
    let addressed = match federation.named(from) {
        Some(peer) if federation.only_agrees(peer) => statement.to == federation.node,
        // The sender may know this broker by a key it replaced.
        _ => own.is_own_id(&statement.to),
    };
    if !addressed || statement.exporter != exporter || skew.as_millis() > window {
        return Err(refused());
    }
    Ok(news)
}

/// How long a server that changed its keys waits before it dials a partner that is not linked. Of
/// two that changed theirs the one with the higher ID waits longer, so that they don't replace each
/// other's links.
const LATE_DIAL: Duration = Duration::from_secs(2);

/// Keep a link to `peer` up, reconnecting with backoff.
async fn dial<P, J>(shared: Arc<Shared<P, J>>, peer: BrokerId)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(federation) = shared.federation.clone() else {
        return;
    };
    let Some(url) = federation.peers.get(&peer).map(Peer::url) else {
        return;
    };
    let mut backoff = Duration::from_millis(200);
    let changed = !shared.keys.line().is_empty() && !federation.only_agrees(peer);
    let late = changed.then(|| {
        LATE_DIAL
            * if federation.id < federation.present_id(peer) {
                1
            } else {
                3
            }
    });
    loop {
        if let Some(late) = late {
            tokio::select! {
                () = tokio::time::sleep(late) => {}
                () = shared.cancel.cancelled() => return,
            }
            if federation.has_link(peer) {
                continue;
            }
        }
        let connected = async {
            let destination = rtk_net::Destination::parse(&url).map_err(|e| e.outcome())?;
            let network = federation
                .networks
                .get(&peer)
                .ok_or(Outcome::TargetUnavailable)?;
            let ws = network
                .connect_websocket(destination, link_limits(), rtk_net::SendProgress::default())
                .await
                .map_err(|e| e.outcome())?;
            let mut exporter = [0u8; 32];
            ws.export_keying_material(&mut exporter, crate::server::EXPORTER_LABEL, None)
                .map_err(|_| Outcome::Failed)?;
            let mut wire = Wire::Out(Box::new(ws));
            let hello =
                sign_hello(&shared, &federation, peer, exporter).map_err(|e| e.outcome())?;
            wire.send(&PeerMessage::Hello(hello))
                .await
                .map_err(|e| e.outcome())?;
            let answer = tokio::time::timeout(HEARTBEAT, wire.recv())
                .await
                .map_err(|_| Outcome::TimedOut)?;
            let Some((PeerMessage::Hello(hello), _)) = answer else {
                return Err(Outcome::TargetUnavailable);
            };
            let answered = check_hello(&shared, &federation, &hello, exporter)
                .await
                .map_err(|e| e.outcome())?;
            if answered != peer {
                return Err(Outcome::TargetMismatch);
            }
            Ok(wire)
        };
        let wire = tokio::select! {
            wire = connected => wire,
            () = shared.cancel.cancelled() => return,
        };
        match wire {
            Ok(wire) => {
                backoff = Duration::from_millis(200);
                run_link(shared.clone(), peer, wire).await;
            }
            Err(outcome) => note!(
                Debug,
                Step::Connect,
                "no link to a peer; tried again after the wait",
                peer,
                wait = backoff,
                outcome
            ),
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            () = shared.cancel.cancelled() => return,
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

/// Authority events and barriers, in order on one link.
enum ForeignEvent {
    Change(ForeignRevocation),
    Synced,
    Position(BTreeMap<rtk_proto::Scope, (u64, rtk_proto::EntryHash)>),
}

/// Charge the complete received frame, including checkpoints. The permit
/// travels with the queued event and is released on dequeue or link reset.
struct AuthorityQueue {
    events: mpsc::Sender<(ForeignEvent, tokio::sync::OwnedSemaphorePermit)>,
    bytes: Arc<Semaphore>,
}

impl AuthorityQueue {
    async fn enqueue(&self, event: ForeignEvent, size: usize) -> bool {
        // Wire::recv has already enforced MAX_MESSAGE.
        let Ok(permit) = self.bytes.clone().acquire_many_owned(size as u32).await else {
            return false;
        };
        self.events.send((event, permit)).await.is_ok()
    }
}

/// Judge a peer's revocation, without applying it. An error is a passing one.
pub(crate) async fn judge<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    entry: &ForeignRevocation,
) -> BrokerResult<Foreign>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let claimed = &entry.credential.statement;
    // One that was kept outlasts a change of the peer's pinned orgs. The peer may get this org back,
    // and with it a checkpoint that lies behind the entry.
    if !federation.speaks_for(peer, claimed.org) {
        return Ok(Foreign::Unproven);
    }
    if crate::identity::of_another_org(shared, claimed.principal_id, claimed.org).await? {
        // Neither kept nor passed on. The link stands: the peer may only relay what another
        // org made up.
        note!(
            Refused,
            Step::Authentication,
            "a peer's revocation names somebody of another org; ignored",
            peer,
            principal = claimed.principal_id,
            org = claimed.org
        );
        return Ok(Foreign::Ignored);
    }
    match claimed.require_home() {
        Ok(()) => {}
        Err(Outcome::SignatureInvalid) => {
            note!(
                Refused,
                Step::Authentication,
                "forged home on a peer revocation",
                peer,
                principal = claimed.principal_id,
                org = claimed.org
            );
            return Ok(Foreign::Ignored);
        }
        Err(_) => {
            // Replay returns the same immutable credential. Both proxy sessions and
            // foreign admissions require the home opening, so this legacy identity
            // cannot have either here. Let the batch reach its replay checkpoint.
            note!(
                Refused,
                Step::Authentication,
                "peer revocation lacks a home binding; ignored",
                peer,
                principal = claimed.principal_id
            );
            return Ok(Foreign::Ignored);
        }
    }
    crate::authority::prove_foreign(
        shared,
        &entry.credential,
        &entry.event,
        entry.issuer.as_deref(),
    )
    .await
}

/// Serve an authenticated link until it ends: the authority first, then secret ends and ordinary
/// traffic, incoming messages handled without blocking the link.
async fn run_link<P, J>(shared: Arc<Shared<P, J>>, peer: BrokerId, mut wire: Wire)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(federation) = shared.federation.clone() else {
        return;
    };
    let Some(pinned) = federation.peers.get(&peer) else {
        return;
    };
    let Ok(orgs) = crate::wire::encode(&pinned.orgs) else {
        return;
    };
    let checkpoint_prefix = message_id(
        "ratatoskr.federation.replay-checkpoint-v2",
        &[shared.keys.original_id().as_bytes(), peer.as_bytes(), &orgs],
    );
    let checkpoint_key = move |scope: rtk_proto::Scope| -> BrokerResult<_> {
        Ok(crate::wire::state_key(
            "replay-position",
            &crate::wire::encode(&(checkpoint_prefix, scope))?,
        ))
    };
    use crate::authority::timely;
    let loaded = async {
        let mut positions = BTreeMap::new();
        let mut scopes = timely(shared.journals.authority.scopes()).await?;
        scopes.retain(|scope| matches!(scope, rtk_proto::Scope::Principal(_)));
        // Keep database round trips bounded while the peer waits for our resume.
        for batch in scopes.chunks(1_000) {
            let keys = batch
                .iter()
                .copied()
                .map(checkpoint_key)
                .collect::<BrokerResult<Vec<_>>>()?;
            let values = timely(shared.journals.primary.states(
                JournalKind::Authority,
                rtk_proto::Scope::Deployment,
                &keys,
            ))
            .await?;
            for (&scope, value) in batch.iter().zip(values) {
                let Some(bytes) = value else { continue };
                positions.insert(
                    scope,
                    crate::wire::decode::<(u64, rtk_proto::EntryHash)>(&bytes)?,
                );
                // Each encoded tuple fits in 256 bytes. Omitted scopes replay from the start.
                if positions.len() == MAX_MESSAGE / 256 {
                    return Ok(positions);
                }
            }
        }
        Ok::<_, BrokerError>(positions)
    }
    .await;
    let positions = match loaded {
        Ok(positions) => positions,
        Err(error) => {
            note!(
                Warn,
                Step::Journal,
                "peer replay checkpoint unavailable",
                peer,
                outcome = error.outcome(),
                development_detail = rtk_env::log::causes(&error)
            );
            return;
        }
    };
    let (priority, authority) = mpsc::channel(LANE);
    let (ends, ends_rx) = mpsc::channel(LANE);
    let (normal, normal_rx) = mpsc::channel(LANE);
    let (out, mirror) = mpsc::channel(1);
    let mut outbound = Outbound {
        authority,
        ends: ends_rx,
        normal: normal_rx,
        mirror,
        // All earlier confirmations are part of the mandatory startup snapshot.
        through: *federation.revocations.borrow(),
    };
    // Retire the previous owner before exposing a new link. A third arrival
    // also cancels a replacement that is still waiting for the old cleanup.
    let Some(room) = federation.rooms.get(&peer) else {
        return;
    };
    let reset = shared.cancel.child_token();
    std::mem::replace(
        &mut *room.latest.lock().unwrap_or_else(|e| e.into_inner()),
        reset.clone(),
    )
    .cancel();
    let _serving = room.serving.lock().await;
    if reset.is_cancelled() {
        return;
    }
    let ready = Arc::new(LinkReady::default());
    federation
        .links
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            peer,
            Link {
                ready: ready.clone(),
                ends,
                normal,
                reset: reset.clone(),
            },
        );
    note!(Info, Step::Network, "peer link up", peer);
    if priority
        .send(Priority::Frame(PeerMessage::AuthorityResume { positions }))
        .await
        .is_err()
    {
        return;
    }
    let (resume_tx, resume_rx) = oneshot::channel();
    let mut resume_tx = Some(resume_tx);
    // Reconnect at the receiver's last applied batch, bound to journal content and pinned orgs.
    let replay = shared.clone();
    let excluded = pinned.orgs.clone();
    let replay_reset = reset.clone();
    let source = federation.clone();
    let worker_priority = priority.clone();
    shared.tracker.spawn(async move {
        let positions = tokio::select! {
            result = tokio::time::timeout(HEARTBEAT, resume_rx) => match result {
                Ok(Ok(positions)) => positions,
                _ => {
                    replay_reset.cancel();
                    return;
                }
            },
            () = replay_reset.cancelled() => return,
        };
        let replayed = tokio::select! {
            result = crate::authority::replay_revocations(&replay, &source.revocations, &excluded, &positions, &priority) => result,
            () = replay_reset.cancelled() => return,
        };
        if let Err(error) = replayed {
            note!(Warn, Step::Journal, "revocation delivery interrupted; resuming on the next link", peer, outcome = error.outcome(), development_detail = rtk_env::log::causes(&error));
            replay_reset.cancel();
        }
    });
    // Checkpoints and changes from this peer are processed in wire order.
    let (events, mut authority_rx) = mpsc::channel(LANE);
    let authority = AuthorityQueue {
        events,
        bytes: Arc::new(Semaphore::new(MAX_MESSAGE)),
    };
    let worker = shared.clone();
    let worker_federation = federation.clone();
    let worker_reset = reset.clone();
    let worker_ready = ready.clone();
    shared.tracker.spawn(async move {
        loop {
            let next = tokio::select! {
                next = authority_rx.recv() => next.map(|(event, _permit)| event),
                () = worker_reset.cancelled() => None,
            };
            let entry = match next {
                Some(ForeignEvent::Change(entry)) => entry,
                Some(ForeignEvent::Position(positions)) => {
                    // The checkpoint follows every preceding durable application. Losing a
                    // checkpoint may replay a batch; it can never skip an unapplied event. One that
                    // cannot be proven yet was kept before; one that found no room there must come
                    // again, so nothing behind it is checkpointed.
                    if worker_ready.turned_away.get().is_some() {
                        continue;
                    }
                    let persisted: BrokerResult<()> = async {
                        let mut tx = worker
                            .journals
                            .primary
                            .begin_apply(JournalKind::Authority, rtk_proto::Scope::Deployment, None)
                            .await?;
                        for (scope, position) in positions {
                            let key = checkpoint_key(scope)?;
                            tx.put(key, crate::wire::encode(&position)?).await?;
                        }
                        tx.commit().await?;
                        Ok(())
                    }
                    .await;
                    if let Err(error) = persisted {
                        note!(
                            Warn,
                            Step::Journal,
                            "peer replay checkpoint failed; link reset",
                            peer,
                            outcome = error.outcome(),
                            development_detail = rtk_env::log::causes(&error)
                        );
                        worker_reset.cancel();
                        break;
                    }
                    continue;
                }
                Some(ForeignEvent::Synced) => {
                    worker_ready.incoming.store(true, Ordering::Release);
                    if worker_priority
                        .send(Priority::Frame(PeerMessage::AuthorityReady))
                        .await
                        .is_err()
                    {
                        worker_reset.cancel();
                        break;
                    }
                    continue;
                }
                None => break,
            };
            let taken = tokio::select! {
                () = worker_reset.cancelled() => break,
                result = crate::unproven::take(
                    &worker,
                    &worker_federation,
                    peer,
                    &worker_ready.turned_away,
                    entry,
                ) => result,
            };
            if let Err(error) = taken {
                note!(
                    Warn,
                    Step::Journal,
                    "a peer's revocation was not applied; link reset",
                    peer,
                    outcome = error.outcome(),
                    development_detail = rtk_env::log::causes(&error)
                );
                worker_reset.cancel();
                break;
            }
        }
    });
    // Two control messages, plus one slot each for the permit-limited page
    // request, checkpoint and reply. The wire reader is the only producer.
    const RESERVED: usize = 3;
    let (mirror_tx, mirror_rx) = mpsc::channel(2 + RESERVED);
    let mut parts = crate::mirror::Parts::default();
    let mut assembling = None;
    let broker = shared.clone();
    let links = federation.clone();
    let stop = reset.clone();
    let gate = ready.clone();
    shared.tracker.spawn(async move {
        tokio::select! {
            result = mirror_link(broker, links, peer, gate, mirror_rx, out) => {
                if let Err(error) = result {
                    note!(Warn, Step::Journal, "peer journal mirror stopped", peer, outcome = error.outcome(), development_detail = rtk_env::log::causes(&error));
                }
            }
            () = stop.cancelled() => {}
        }
    });
    let budget = Arc::new(Semaphore::new(IN_FLIGHT + AGREEMENT));
    let mut heartbeat =
        tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
    let mut synced = false;
    let mut pending: Option<(u64, tokio::time::Instant)> = None;
    let mut last_heard = tokio::time::Instant::now();
    loop {
        // New confirmations cannot move an earlier one's deadline. Bound
        // even a long sequence of individually successful reads and writes.
        if pending.is_some_and(|(count, _)| outbound.through >= count) {
            pending = None;
        }
        let count = *federation.revocations.borrow();
        if synced && count > outbound.through {
            let (_, since) = pending.get_or_insert_with(|| (count, tokio::time::Instant::now()));
            if since.elapsed() >= HEARTBEAT * 4 {
                note!(
                    Warn,
                    Step::Network,
                    "revocations cannot be sent to a peer; link reset",
                    peer,
                    waited = since.elapsed(),
                    limit = HEARTBEAT * 4
                );
                break;
            }
        }
        // Give inbound frames a turn even while a large replay fills the writer.
        tokio::select! {
            () = reset.cancelled() => break,
            _ = heartbeat.tick() => {
                if let Err(error) = federation.require_trust(peer) {
                    note!(Warn, Step::Network, "the trust in a peer ended; link closed", peer, outcome = rtk_types::HasOutcome::outcome(&error));
                    break;
                }
                let silent = last_heard.elapsed();
                if silent > HEARTBEAT * 4 {
                    note!(Warn, Step::Network, "a peer is silent; link reset", peer, silent, limit = HEARTBEAT * 4);
                    break;
                }
                if !send_or_reset(&mut wire, &PeerMessage::Ping, &reset).await {
                    note!(Warn, Step::Network, "a peer takes no heartbeat; link reset", peer);
                    break;
                }
            }
            next = outbound.next(&federation.revocations, ready.outgoing.load(Ordering::Acquire)) => {
                let Some(message) = next else { continue };
                if let Err(error) = federation.require_trust(peer) {
                    note!(Warn, Step::Network, "the trust in a peer ended; link closed", peer, outcome = rtk_types::HasOutcome::outcome(&error));
                    break;
                }
                // Cursor recovery uses solicited responses. No live content may leave a
                // fail-closed sequencer or forwarding broker, even if it was already queued.
                if matches!(message, PeerMessage::Deliver { .. })
                    && shared.journals.require_not_fail_closed().is_err()
                {
                    note!(Debug, Step::Delivery, "delivery to a peer held back; the journals are fail-closed", peer);
                    continue;
                }
                if !send_or_reset(&mut wire, &message, &reset).await {
                    note!(Warn, Step::Network, "a peer takes no frame; link reset", peer);
                    break;
                }
                if matches!(message, PeerMessage::AuthoritySynced) {
                    synced = true;
                }
            }
            message = wire.recv() => {
                let Some((message, size)) = message else {
                    note!(Info, Step::Network, "a peer closed the link or sent what cannot be read", peer);
                    break;
                };
                if let Err(error) = federation.require_trust(peer) {
                    note!(Warn, Step::Network, "the trust in a peer ended; link closed", peer, outcome = rtk_types::HasOutcome::outcome(&error));
                    break;
                }
                last_heard = tokio::time::Instant::now();
                if matches!(message, PeerMessage::AuthorityReady) && !synced {
                    note!(Refused, Step::Network, "a peer sent its messages out of order; link reset", peer);
                    break;
                }
                if let PeerMessage::AuthorityResume { positions } = message {
                    let Some(sender) = resume_tx.take() else {
                        note!(Refused, Step::Network, "a peer sent its messages out of order; link reset", peer);
                        break;
                    };
                    if sender.send(positions).is_err() { break; }
                    continue;
                }
                if resume_tx.is_some() && !matches!(message, PeerMessage::Ping) {
                    note!(Refused, Step::Network, "a peer sent its messages out of order; link reset", peer);
                    break;
                }
                if let PeerMessage::JournalPart { checkpoint, first, last, bytes } = message {
                    if first {
                        parts = crate::mirror::Parts::default();
                        drop(assembling.take());
                        let limit = if checkpoint { &room.checkpoint } else { &room.reply };
                        assembling = limit.clone().try_acquire_owned().ok().map(|slot| (checkpoint, slot));
                    }
                    if let Some((kind,slot)) = assembling.take() {
                        if kind!=checkpoint {continue;}
                        match parts.add(first,last,bytes,checkpoint) {
                            Ok(Some(bytes)) => {
                                let part = PeerMessage::JournalPart {checkpoint,first:true,last:true,bytes};
                                let _ = mirror_tx.try_send((part,Some(slot)));
                            }
                            Ok(None) => assembling=Some((kind,slot)),
                            Err(_) => {
                                parts=crate::mirror::Parts::default();
                                note!(Refused, Step::Journal, "discarded invalid journal fragment", peer);
                            }
                        }
                    }
                    continue;
                }
                if matches!(message, PeerMessage::MirrorStatus {..} | PeerMessage::JournalHeads(_) | PeerMessage::JournalStored(_) | PeerMessage::JournalNext{..}) {
                    // Feedback and offers can be repeated. Leave room for the
                    // JournalNext that follows MirrorStatus and JournalStored.
                    let permit=if matches!(message,PeerMessage::JournalNext{..}) {
                        let Ok(slot)=room.page.clone().try_acquire_owned() else {continue;};
                        Some(slot)
                    } else if mirror_tx.capacity()>RESERVED {
                        None
                    } else {continue;};
                    let _ = mirror_tx.try_send((message,permit));
                    continue;
                }
                let handled = tokio::select! {
                    result = handle(&shared, &federation, peer, (message, size), &budget, &authority, &ready) => result,
                    () = reset.cancelled() => break,
                    // A full inbound queue can hide a disconnected socket
                    // from the heartbeat loop. Limit only a single stalled send.
                    () = tokio::time::sleep(HEARTBEAT * 4) => {
                        note!(Warn, Step::Network, "a message of a peer is not taken in time; link reset", peer, limit = HEARTBEAT * 4);
                        break;
                    }
                };
                if !handled {
                    note!(Warn, Step::Network, "peer protocol refused; link reset", peer);
                    break;
                }
            }
        }
    }
    reset.cancel();
    // The next owner cannot publish a link until all these tables are drained.
    federation
        .links
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&peer);
    federation
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|_, waiting| waiting.peer != peer);
    let homes = federation
        .homes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&peer);
    for known in homes.into_iter().flatten() {
        known.1.over.cancel();
    }
    federation
        .proxied
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|_, entry| entry.disconnect(peer));
    let mut homed = Vec::new();
    federation
        .forwarded
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|device, peers| {
            if let Some(session) = peers.remove(&peer) {
                homed.push((*device, session));
            }
            !peers.is_empty()
        });
    for (device, session) in homed {
        shared
            .hub
            .close_session(device, session, &Outcome::TargetUnavailable);
    }
    // The relays through this link end; the brokers on their other side hear of it, so the
    // device resumes from its cursors and the sequencer ends its proxied session.
    let relays: Vec<(BrokerId, DeviceAddress, SessionId)> = {
        let mut relayed = federation.relayed.lock().unwrap_or_else(|e| e.into_inner());
        let mut ended = Vec::new();
        relayed.retain(|(next, device), relay| {
            if *next == peer {
                ended.push((relay.from, *device, relay.home));
                false
            } else if relay.from == peer {
                ended.push((*next, *device, relay.home));
                false
            } else {
                true
            }
        });
        ended
    };
    for (other, device, session) in relays {
        federation.notify(other, PeerMessage::Ended { device, session });
    }
    note!(Info, Step::Network, "peer link down", peer);
}

/// Whether `message` belongs to the agreement of a cluster, or to the link that carries it.
fn for_agreement(message: &PeerMessage) -> bool {
    match message {
        PeerMessage::Hello(_)
        | PeerMessage::Ping
        | PeerMessage::AuthoritySynced
        | PeerMessage::AuthorityReady => true,
        #[cfg(feature = "raft")]
        PeerMessage::RaftRequest { .. } | PeerMessage::RaftAnswer { .. } => true,
        _ => false,
    }
}

/// Handle one incoming message; slow work runs in its own task, at most [`IN_FLIGHT`] at once.
/// False when the link must be reset.
async fn handle<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    (message, size): (PeerMessage, usize),
    budget: &Arc<Semaphore>,
    authority: &AuthorityQueue,
    ready: &Arc<LinkReady>,
) -> bool
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !ready.incoming.load(Ordering::Acquire)
        && !matches!(
            message,
            PeerMessage::Hello(_)
                | PeerMessage::Ping
                | PeerMessage::Authority { .. }
                | PeerMessage::AuthoritySynced
                | PeerMessage::AuthorityPosition { .. }
                | PeerMessage::AuthorityReady
        )
    {
        return false;
    }
    if !shared.appointed.is_empty() && asks_a_home(&message) {
        // The log in these stores ended with the lost server. No answer is no word about anybody.
        if let PeerMessage::Lookup { id, .. } = message {
            federation.notify(peer, PeerMessage::LookupUnavailable { id });
        }
        return true;
    }
    if (federation.members_only() || federation.only_agrees(peer)) && !for_agreement(&message) {
        // Unanswered. The link begins anew once this broker serves, unless only one node does.
        return true;
    }
    match message {
        PeerMessage::FetchJournals(_)
        | PeerMessage::JournalCoverage(_)
        | PeerMessage::FetchEntries
        | PeerMessage::AuthorityResume { .. } => return false,
        PeerMessage::AuthorityPosition { positions } => {
            return authority
                .enqueue(ForeignEvent::Position(positions), size)
                .await;
        }
        PeerMessage::AuthoritySynced => return authority.enqueue(ForeignEvent::Synced, size).await,
        PeerMessage::AuthorityReady => {
            ready.outgoing.store(true, Ordering::Release);
            ready.offer.notify_one();
        }
        PeerMessage::EnrollmentRequests { id, .. } => federation.answer(peer, id, message),
        PeerMessage::EnrollmentPoll {
            id,
            exchange,
            limit,
        } => {
            if !federation
                .cluster
                .get()
                .is_some_and(|nodes| nodes.contains(&peer))
            {
                return false;
            }
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                too_many_questions(peer);
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                let _permit = permit;
                if shared.journals.mode() != crate::ServingMode::Serving
                    || crate::identity::verify_access(&shared, &exchange.access, None)
                        .await
                        .is_err()
                {
                    return;
                }
                if let Ok(requests) = shared.enrollment_relay.exchange(
                    shared.broker_id(),
                    exchange.access.authority.org,
                    exchange.answers,
                    usize::from(limit),
                ) {
                    federation.notify(peer, PeerMessage::EnrollmentRequests { id, requests });
                }
            });
        }
        #[cfg(feature = "raft")]
        PeerMessage::RaftAnswer { id, .. } => federation.answer(peer, id, message),
        #[cfg(feature = "raft")]
        PeerMessage::RaftRequest { id, body } => {
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                too_many_questions(peer);
                return true;
            };
            let Ok(request) = crate::wire::decode::<crate::raft::Rpc>(&body) else {
                return false;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.tracker.clone().spawn(async move {
                let response = tokio::select! {
                    response = shared.leases.raft_rpc(peer, request) => response,
                    () = shared.cancel.cancelled() => None,
                };
                if let Some(response) = response
                    && let Ok(body) = rtk_codec::to_vec(&response)
                {
                    federation.notify(peer, PeerMessage::RaftAnswer { id, body });
                }
                drop(permit);
            });
        }
        PeerMessage::JournalHeads(_)
        | PeerMessage::MirrorStatus { .. }
        | PeerMessage::JournalStored(_)
        | PeerMessage::JournalNext { .. }
        | PeerMessage::JournalPart { .. } => return false,
        PeerMessage::Hello(_) | PeerMessage::Ping => {}
        PeerMessage::Visible { id } => {
            let report = federation
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&id)
                .filter(|waiting| waiting.peer == peer)
                .and_then(|waiting| waiting.visibility.take());
            if let Some(visibility) = report {
                visibility.confirm();
            }
        }
        PeerMessage::Located { id, .. }
        | PeerMessage::Response { id, .. }
        | PeerMessage::Found { id, .. }
        | PeerMessage::LookupUnavailable { id }
        | PeerMessage::RelayChecked { id, .. }
        | PeerMessage::HookAnswer { id, .. }
        | PeerMessage::MembershipChecked { id, .. }
        | PeerMessage::AdmissionValidated { id, .. }
        | PeerMessage::Journal { id, .. } => federation.answer(peer, id, message),
        PeerMessage::Locate { id, space, path } => {
            // A query along a looping or over-long path is not answered or passed on.
            if !path
                .last()
                .is_some_and(|last| federation.stands_for(last, peer))
                || path.len() > usize::from(MAX_HOPS)
                || path.contains(&federation.id)
            {
                return true;
            }
            // Past the budget a query goes unanswered and the asker's wait runs out.
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                too_many_questions(peer);
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                // A broker that cannot tell now does not deny the space: it stays silent.
                let here = match crate::space::exists(&shared, space).await {
                    Ok(here) => here,
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Storage,
                            "a peer is not told whether a space is here",
                            peer,
                            space,
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                        return;
                    }
                };
                // The stores of a replacement hold more than what moved to it.
                let here = here && !shared.elsewhere(space);
                let relays = if here {
                    Some(0)
                } else if path.len() < usize::from(MAX_HOPS) {
                    // A request reaching here could still take another hop: look further.
                    federation
                        .locate_from(space, &path, nested_wait(&path))
                        .await
                        .0
                        .map(|(_, relays)| relays.saturating_add(1))
                } else {
                    None
                };
                federation.notify(peer, PeerMessage::Located { id, relays });
                drop(permit);
            });
        }
        PeerMessage::Request {
            id,
            route,
            space,
            session,
            origin,
            frame,
        } => {
            if !route_ok(federation, &route, peer) {
                note!(
                    Refused,
                    Step::Policy,
                    "refused a looping or spent route",
                    peer,
                    space
                );
                return true;
            }
            // Apply the same restore policy before both local and relayed dispatch, including
            // cached responses. A remote resume creates a live subscription, so recovery here
            // permits explicit cursor reads and session cleanup, not remote resumes.
            let recovery_read = crate::session::is_read(frame.cap.as_str(), &frame.op)
                && frame.op != rtk_proto::ops::SESSION_RESUME;
            if !recovery_read && let Err(error) = shared.journals.require_not_fail_closed() {
                let corr = frame.corr;
                let shared = shared.clone();
                let federation = federation.clone();
                shared.clone().tracker.spawn(async move {
                    let error = to_members(&shared, space, &origin, error).await;
                    let mut refusal = crate::session::refusal(&error);
                    refusal.corr = corr;
                    let frames = vec![refusal];
                    federation.notify(peer, PeerMessage::Response { id, frames });
                });
                return true;
            }
            // Here, where requests come in their order. What serves them runs side by side.
            let certificate = &origin.certificate.statement;
            let device = (certificate.principal, certificate.device);
            let known = federation.arrived(peer, device, session);
            if let Some((_, Some(followed))) = known {
                for other in federation.end_relays(peer, device, followed) {
                    let session = followed;
                    federation.notify(other, PeerMessage::Ended { device, session });
                }
            }
            let (Some((over, _)), Ok(permit)) = (known, budget.clone().try_acquire_owned()) else {
                let mut refusal = crate::session::refusal(&BrokerError::Overloaded {
                    retry_after: DurationMs::from_millis(shared.limits.retry_after_ms),
                });
                refusal.corr = frame.corr;
                federation.notify(
                    peer,
                    PeerMessage::Response {
                        id,
                        frames: vec![refusal],
                    },
                );
                return true;
            };
            let Some(reply) = federation.link(peer) else {
                return false;
            };
            let earlier = federation
                .seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check(route.message);
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                let frames = match earlier {
                    // A duplicate message ID: the first answer, once it exists; never twice.
                    Some(Some(frames)) => frames,
                    Some(None) => return,
                    None => {
                        let crosses = crate::introduction::crosses(&frame);
                        #[cfg(feature = "gateway-links")]
                        let crosses = crosses || crate::links::is_redemption(&frame);
                        let report = VisibilityReport {
                            link: reply.normal.clone(),
                            id,
                        };
                        let frames = if crosses
                            || crate::space::exists(&shared, space).await.unwrap_or(false)
                        {
                            let space = (!crosses).then_some(space);
                            serve_request(
                                &shared,
                                &federation,
                                peer,
                                space,
                                session,
                                &over,
                                &route,
                                &origin,
                                frame,
                                report,
                            )
                            .await
                        } else {
                            relay_request(
                                &shared,
                                &federation,
                                peer,
                                &route,
                                space,
                                session,
                                &over,
                                origin,
                                frame,
                                report,
                            )
                            .await
                        };
                        federation
                            .seen
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .answer(route.message, frames.clone());
                        frames
                    }
                };
                let _ = reply
                    .normal
                    .send(PeerMessage::Response { id, frames })
                    .await;
                drop(permit);
            });
        }
        PeerMessage::Deliver {
            route,
            device,
            frame,
        } => {
            if shared.journals.require_not_fail_closed().is_err() {
                return true;
            }
            // Only to a homed device whose session forwarded to this peer, or along a relay of
            // the device's requests to this peer; once per message ID.
            let session = federation.forwarded_session(device, peer);
            let relay = federation.relay_of(peer, device);
            if (session.is_none() && relay.is_none()) || !route_ok(federation, &route, peer) {
                return true;
            }
            let duplicate = federation
                .seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check(route.message)
                .is_some();
            if duplicate {
                return true;
            }
            match (session, relay) {
                (Some(session), _) => {
                    if !shared.hub.offer(device, frame) {
                        // No live session, or one too slow to keep up: the proxied session
                        // ends and the device resumes from its cursor.
                        federation.notify(peer, PeerMessage::Ended { device, session });
                    }
                }
                (None, Some(relay)) => {
                    let onward = (route.hops_left > 1).then(|| {
                        let mut path = route.path.clone();
                        path.push(federation.id);
                        PeerMessage::Deliver {
                            route: Route {
                                message: route.message,
                                path,
                                hops_left: route.hops_left - 1,
                            },
                            device,
                            frame,
                        }
                    });
                    let relayed = onward.is_some_and(|onward| {
                        federation
                            .link(relay.from)
                            .is_some_and(|link| link.lane(&onward).try_send(onward).is_ok())
                    });
                    if !relayed {
                        // The relay cannot keep up (or the route is spent): the pairing ends
                        // on both sides, and the device resumes from its cursor.
                        for other in federation.end_relays(peer, device, relay.home) {
                            federation.notify(
                                other,
                                PeerMessage::Ended {
                                    device,
                                    session: relay.home,
                                },
                            );
                        }
                        federation.notify(
                            peer,
                            PeerMessage::Ended {
                                device,
                                session: relay.home,
                            },
                        );
                    }
                }
                (None, None) => {}
            }
        }
        PeerMessage::Wake { devices } => {
            let now = shared.now();
            // One principal's devices. Only those that registered here are known here, and a false
            // wake costs such a device one fetch.
            let registered = devices
                .into_iter()
                .take(WOKEN)
                .filter(|device| crate::push::ping(shared, *device, now))
                .count();
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Broker,
                "a partner's server has something for devices that are registered here",
                registered
            );
        }
        PeerMessage::Ended { device, session } => {
            // Cancel lookups before draining relays. Registration checks this token under
            // the same homes lock, so a late lookup cannot put the relay back.
            federation.left(peer, device, session);
            // As a forwarding broker: the pairing ended on one side of a relay, so it ends on
            // the other.
            for other in federation.end_relays(peer, device, session) {
                federation.notify(other, PeerMessage::Ended { device, session });
            }
            if rtk_env::failpoint!(&format!("broker.relay_ended.{}", device.1)).is_err() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            // As the sequencer: the device's home session ended, and so does its proxied one.
            {
                let mut proxied = federation.proxied.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = proxied.get_mut(&device)
                    && entry.home == session
                    && !entry.disconnect(peer)
                {
                    proxied.remove(&device);
                }
            }
            // As the home broker: the device's proxied session ended at the sequencer, so its
            // session here ends and the device resumes from its cursors.
            if federation.forwarded_session(device, peer) == Some(session) {
                shared
                    .hub
                    .close_session(device, session, &Outcome::TargetUnavailable);
            }
        }
        PeerMessage::Authority {
            route,
            issuer,
            credential,
            event,
        } => {
            if !route_ok(federation, &route, peer)
                || !federation.speaks_for(peer, credential.statement.org)
            {
                // A peer replays every revocation it holds, including those of orgs it is not
                // pinned to speak for here; those are not taken from it.
                note!(
                    Refused,
                    Step::Policy,
                    "refused an authority event for an org the peer does not speak for",
                    peer,
                    org = credential.statement.org
                );
                return true;
            }
            // Never relay a space end offered as a principal broadcast.
            // Only its sequencer can sign a notice, for members alone.
            if matches!(
                &*event,
                AuthorityEvent::Revocation {
                    target: rtk_proto::RevocationTarget::Secret { .. }
                        | rtk_proto::RevocationTarget::SecretThrough { .. },
                    ..
                }
            ) {
                return true;
            }
            return authority
                .enqueue(
                    ForeignEvent::Change(ForeignRevocation {
                        credential,
                        event,
                        issuer,
                    }),
                    size,
                )
                .await;
        }
        // Legacy consents are transferable invitations, never completed-admission proof.
        PeerMessage::JournalRead { id, .. } => {
            federation.notify(
                peer,
                PeerMessage::Journal {
                    id,
                    page: None,
                    refused: Some(Outcome::NotFound),
                },
            );
        }
        PeerMessage::CheckRelay {
            id,
            certificate,
            credential,
        } => {
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                too_many_questions(peer);
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                let _permit = permit;
                let checked = async {
                    shared.journals.require_not_fail_closed()?;
                    let sender = crate::session::verify_origin(
                        &shared,
                        &certificate,
                        &credential,
                        shared.now(),
                        false,
                    )
                    .await?;
                    if sender != credential.statement {
                        return Err(BrokerError::refused(Outcome::NotAdmitted));
                    }
                    shared.probationary(sender.org, sender.principal_id).await
                }
                .await;
                let probationary = match checked {
                    Ok(value) => Some(value),
                    Err(BrokerError::Refused(_)) => None,
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Authentication,
                            "a relayed device could not be checked for a peer",
                            peer,
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                        return;
                    }
                };
                federation.notify(peer, PeerMessage::RelayChecked { id, probationary });
            });
        }
        PeerMessage::CheckMembership { id, question } => {
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                too_many_questions(peer);
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                let check = async {
                    shared.journals.require_not_fail_closed()?;
                    let home = federation.peer_line(peer);
                    let key = shared.sequencer_keys();
                    if !federation.stands_for(&question.home, peer)
                        || question.sequencer != shared.broker_id()
                    {
                        return Err(BrokerError::not_found());
                    }
                    let (entries, _) = crate::identity::co_member_key(
                        &shared,
                        question.sender,
                        question.key,
                        question.space,
                        question.recipient,
                    )
                    .await?;
                    let signer = shared.keys.signing().clone();
                    crate::space::run_compute(&shared, move || {
                        let admission = entries
                            .iter()
                            .find(|entry| {
                                crate::identity_admission::permits(
                                    entry,
                                    &home,
                                    &key,
                                    question.recipient,
                                    question.space,
                                )
                                .is_ok()
                            })
                            .cloned()
                            .ok_or_else(BrokerError::not_found)?;
                        Ok(Box::new(MembershipProof {
                            attestation: Signed::sign((*question).clone(), &signer)?,
                            admission,
                        }))
                    })
                    .await
                };
                let proof = tokio::time::timeout(ANSWER_WAIT, check)
                    .await
                    .ok()
                    .and_then(Result::ok);
                federation.notify(peer, PeerMessage::MembershipChecked { id, proof });
                drop(permit);
            });
        }
        PeerMessage::ValidateAdmission {
            id,
            certificate,
            permission,
        } => {
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                too_many_questions(peer);
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                let validation =
                    crate::identity_admission::validate(&shared, peer, *certificate, *permission)
                        .await;
                let validation = match validation {
                    Ok(validation) => Some(Some(Box::new(validation))),
                    Err(error) => match rtk_types::HasOutcome::outcome(&error) {
                        Outcome::NotFound | Outcome::SignatureInvalid | Outcome::Malformed => {
                            Some(None)
                        }
                        // Trouble of its own is no word about the device, so nothing is said.
                        _ => None,
                    },
                };
                if let Some(validation) = validation {
                    federation.notify(peer, PeerMessage::AdmissionValidated { id, validation });
                }
                drop(permit);
            });
        }
        PeerMessage::AdmittedJournalRead {
            id,
            principal,
            after,
            space,
            reader,
            admissions,
        } => {
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                too_many_questions(peer);
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                note!(
                    Debug,
                    Step::Journal,
                    "a peer reads a homed principal's journal for a member",
                    peer,
                    principal,
                    space,
                    reader
                );
                let (page, refused) = match tokio::time::timeout(
                    ANSWER_WAIT,
                    crate::identity::homed_page(&shared, principal, after, space, peer, admissions),
                )
                .await
                {
                    Ok(Ok(page)) => (page.map(Box::new), None),
                    Ok(Err(error)) => (None, Some(rtk_types::HasOutcome::outcome(&error))),
                    Err(_) => (None, Some(Outcome::TargetUnavailable)),
                };
                federation.notify(peer, PeerMessage::Journal { id, page, refused });
                drop(permit);
            });
        }
        PeerMessage::HookQuestion {
            id,
            route,
            space,
            origin,
            question,
        } => {
            if !route_ok(federation, &route, peer) {
                return true;
            }
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                let answer = Err(Outcome::TargetUnavailable);
                federation.notify(peer, PeerMessage::HookAnswer { id, answer });
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                let answer = crate::partner_hook::answer_peer(
                    &shared,
                    &federation,
                    peer,
                    route,
                    space,
                    *origin,
                    question,
                )
                .await
                .map(Box::new);
                federation.notify(peer, PeerMessage::HookAnswer { id, answer });
                drop(permit);
            });
        }
        PeerMessage::Lookup { id, identifier } => {
            let Ok(permit) = budget.clone().try_acquire_owned() else {
                federation.notify(peer, PeerMessage::LookupUnavailable { id });
                return true;
            };
            let shared = shared.clone();
            let federation = federation.clone();
            shared.clone().tracker.spawn(async move {
                let answer = match crate::server::home_lookup(&shared, identifier).await {
                    Ok(response) => PeerMessage::Found { id, response },
                    Err(_) => PeerMessage::LookupUnavailable { id },
                };
                federation.notify(peer, answer);
                drop(permit);
            });
        }
    }
    true
}

/// Whether only the home of a person can answer `message`, which a replacement is not (§18.4).
fn asks_a_home(message: &PeerMessage) -> bool {
    matches!(
        message,
        PeerMessage::CheckRelay { .. }
            | PeerMessage::ValidateAdmission { .. }
            | PeerMessage::AdmittedJournalRead { .. }
            | PeerMessage::Lookup { .. }
    )
}

/// What a peer's device hears when its request was refused with `error` before anything began. What
/// is only for now is no word about the request (§10.1).
fn unless_passing(error: BrokerError) -> BrokerError {
    match rtk_types::HasOutcome::outcome(&error) {
        Outcome::PolicyInputStale
        | Outcome::Failed
        | Outcome::TimedOut
        | Outcome::JournalUnavailable => BrokerError::refused(Outcome::TargetUnavailable),
        _ => error,
    }
}

/// Relay a device's request for a space this broker does not sequence to the next broker
/// toward its sequencer, which must not be on the request's route, with the route extended and
/// a hop spent; the answer that comes back. The sender must be pinned to speak for the device's
/// org. The relay is remembered, so the sequencer's deliveries and pairing ends come back
/// through it. Once the home session is `over`, nothing more of it is passed on: the next broker must see
/// the device's sessions in their order.
#[allow(clippy::too_many_arguments)]
async fn relay_request<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    from: BrokerId,
    route: &Route,
    space: SpaceId,
    home: SessionId,
    over: &CancellationToken,
    origin: Box<Origin>,
    frame: Frame,
    report: VisibilityReport,
) -> Vec<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let corr = frame.corr;
    let refused = |error: BrokerError| {
        let mut refusal = crate::session::refusal(&error);
        refusal.corr = corr;
        vec![refusal]
    };
    let certificate = &origin.certificate.statement;
    let device = (certificate.principal, certificate.device);
    if !federation.speaks_for(from, origin.credential.statement.org) {
        return refused(BrokerError::refused(Outcome::NotAdmitted));
    }
    for authority in &origin.authorities {
        if let Err(error) = shared.renew_authority(authority.clone()).await {
            return refused(unless_passing(error));
        }
    }
    if let Err(error) = crate::session::verify_origin(
        shared,
        &origin.certificate,
        &origin.credential,
        shared.now(),
        true,
    )
    .await
    {
        return refused(unless_passing(error));
    }
    // The next broker, and each forwarding broker beyond it, must get a hop to spend.
    if route.hops_left <= 1 {
        return refused(BrokerError::refused(Outcome::TargetUnavailable));
    }
    let located = tokio::select! {
        biased;
        () = over.cancelled() => return refused(BrokerError::refused(Outcome::TargetUnavailable)),
        located = federation.locate_from(space, &route.path, nested_wait(&route.path)) => located.0,
    };
    let next = match located {
        Some((next, relays)) if u16::from(relays) + 2 <= u16::from(route.hops_left) => next,
        _ => return refused(BrokerError::refused(Outcome::TargetUnavailable)),
    };
    {
        // The session ends under this lock, so no relay is kept for one that is over.
        let _homes = federation.homes.lock().unwrap_or_else(|e| e.into_inner());
        if over.is_cancelled() {
            return refused(BrokerError::refused(Outcome::TargetUnavailable));
        }
        let mut relayed = federation.relayed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(current) = relayed.get(&(next, device)) {
            // This origin has passed the same checks as the first route.
            // Another path for that session may ask but never redirects replies.
            if current.home != home {
                return refused(BrokerError::refused(Outcome::TargetUnavailable));
            }
        } else {
            if relayed.len() >= RELAYS {
                return refused(BrokerError::Overloaded {
                    retry_after: DurationMs::from_millis(shared.limits.retry_after_ms),
                });
            }
            relayed.insert((next, device), Relay { from, home });
        }
    }
    let mut path = route.path.clone();
    path.push(federation.id);
    let onward = Route {
        message: route.message,
        path,
        hops_left: route.hops_left - 1,
    };
    let query = query_only(&frame);
    let mut origin = origin;
    origin.forwarders.push(federation.own_statement.clone());
    let asked = federation.ask_with_visibility(
        next,
        Some(crate::session::Visibility::relaying(report)),
        |id| PeerMessage::Request {
            id,
            route: onward,
            space,
            session: home,
            origin,
            frame,
        },
    );
    let answer = tokio::select! {
        biased;
        () = over.cancelled() => return refused(unanswered(Some(Silence::NoAnswer), query)),
        answer = asked => answer,
    };
    match answer {
        Ok(PeerMessage::Response { frames, .. }) => {
            if frames.iter().any(out_of_reach) {
                federation.forget_route(space, next);
            }
            frames
        }
        other => {
            federation.forget_route(space, next);
            refused(unanswered(other.err(), query))
        }
    }
}

/// What a peer's device hears instead of `error`, with which its request about `space` was refused before
/// anybody looked whether it is a member. Who is in the space hears the error. Others would learn from it
/// that the space exists (§13.9), so they hear what they hear of a missing one.
async fn to_members<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    origin: &Origin,
    error: BrokerError,
) -> BrokerError
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let statement = &origin.certificate.statement;
    let device = (statement.principal, statement.device);
    // A forwarding broker has no roster to look at.
    let here = crate::space::exists(shared, space).await.unwrap_or(false);
    // Everybody may know of a listed one.
    let public = rtk_proto::CardSubject::Space(space);
    if !here || shared.directory.get(public).is_some() {
        return error;
    }
    match crate::space::listed(shared, device, space).await {
        Ok(Some(_)) => error,
        Ok(None) => BrokerError::not_found(),
        Err(_) => BrokerError::refused(Outcome::TargetUnavailable),
    }
}

/// Run a peer-homed device's request about `space`, if it is about one, in its proxied session here
/// (created on first use).
#[allow(clippy::too_many_arguments)]
async fn serve_request<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    space: Option<SpaceId>,
    home: SessionId,
    over: &CancellationToken,
    route: &Route,
    origin: &Origin,
    frame: Frame,
    report: VisibilityReport,
) -> Vec<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let corr = frame.corr;
    let session = match proxied_session(shared, federation, peer, home, over, origin).await {
        Ok(session) => session,
        Err(error) => {
            let error = unless_passing(error);
            let error = match space {
                Some(space) => to_members(shared, space, origin, error).await,
                None => error,
            };
            let mut refusal = crate::session::refusal(&error);
            refusal.corr = corr;
            return vec![refusal];
        }
    };
    if let Some(space) = space
        && !federation.observe(space, route, &origin.forwarders)
    {
        let mut refusal =
            crate::session::refusal(&BrokerError::refused(Outcome::TargetUnavailable));
        refusal.corr = corr;
        return vec![refusal];
    }
    crate::session::dispatch(
        shared,
        &federation.sessions,
        &federation.router,
        &session,
        frame,
        None,
        Some(report),
    )
    .await
}

/// The proxied session serving the home session `home` of a device homed at `peer` (or relayed
/// by it), creating it on first use: its credential must chain to a pinned org root, its org
/// must be one `peer` is pinned to speak for, its certificate must verify, and it must not be
/// revoked. A proxied session of an earlier home session of the device ends; the new one starts
/// from the cursors the device resumes with. A request of a home session that is `over` may arrive late.
/// It gets none, and does not end what serves the later one.
async fn proxied_session<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    home: SessionId,
    over: &CancellationToken,
    origin: &Origin,
) -> BrokerResult<Arc<Session>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let certificate = &origin.certificate.statement;
    let device = (certificate.principal, certificate.device);
    let gate = {
        let mut creating = federation
            .creating
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Only active creators and their waiters keep a gate alive. Reclaim
        // dead entries before growing the table, including after cancellation.
        if creating.len() == creating.capacity() {
            creating.retain(|_, gate| gate.strong_count() != 0);
        }
        let slot = creating.entry(device).or_default();
        slot.upgrade().unwrap_or_else(|| {
            let gate = Arc::new(tokio::sync::Mutex::new(()));
            *slot = Arc::downgrade(&gate);
            gate
        })
    };
    let _creating = gate.lock().await;
    if over.is_cancelled() {
        return Err(BrokerError::refused(Outcome::TargetUnavailable));
    }
    if !federation.speaks_for(peer, origin.credential.statement.org) {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    {
        let mut proxied = federation.proxied.lock().unwrap_or_else(|e| e.into_inner());
        if over.is_cancelled() {
            return Err(BrokerError::refused(Outcome::TargetUnavailable));
        }
        if let Some(existing) = proxied.get_mut(&device) {
            let session = &existing.session;
            if existing.home == home
                && session.closer.reason().is_none()
                && session.expires > shared.now()
            {
                if session.caller.certificate != origin.certificate
                    || session.caller.credential != origin.credential
                {
                    return Err(BrokerError::refused(Outcome::NotAdmitted));
                }
                existing.peers.insert(peer);
                session
                    .probationary
                    .store(origin.probationary, Ordering::Release);
                return Ok(session.clone());
            }
            // The home serializes its own sessions. Its next request can arrive
            // over another pinned route before the old route detects the loss.
            // Only identical authenticated bindings may cross routes.
            let same = session.caller.certificate == origin.certificate
                && session.caller.credential == origin.credential;
            if !same
                && !existing.peers.contains(&peer)
                && session.expires > shared.now()
                && session.closer.reason().is_none()
            {
                // The earlier route may still own the old credential until
                // disconnect or expiry. Retrying then is safe.
                return Err(BrokerError::refused(Outcome::TargetUnavailable));
            }
            if existing.home != home {
                for old_peer in &existing.peers {
                    federation.left(*old_peer, device, existing.home);
                    if *old_peer != peer
                        && let Some(link) = federation.link(*old_peer)
                    {
                        let ended = PeerMessage::Ended {
                            device,
                            session: existing.home,
                        };
                        // Losing this notification leaves a connected device
                        // waiting forever. Link cleanup also forces a resume.
                        if link.normal.try_send(ended).is_err() {
                            note!(
                                Warn,
                                Step::Network,
                                "a peer cannot be told that a session ended; link reset",
                                peer = *old_peer,
                                device = device.1
                            );
                            link.reset.cancel();
                        }
                    }
                }
            }
            session.closer.close(Outcome::TimedOut);
            proxied.remove(&device);
        }
    }
    for authority in &origin.authorities {
        shared.renew_authority(authority.clone()).await?;
    }
    let session = federation
        .sessions
        .proxy(
            shared,
            peer,
            origin.certificate.clone(),
            origin.credential.clone(),
            origin.probationary,
        )
        .await?;
    let (ends, queue) = mpsc::channel(LANE);
    federation
        .proxied
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            device,
            Proxied {
                ends,
                peers: [peer].into(),
                home,
                session: session.clone(),
            },
        );
    shared.tracker.spawn(urgent_ends(
        shared.clone(),
        federation.clone(),
        session.clone(),
        queue,
    ));
    shared.tracker.spawn(pump(
        shared.clone(),
        federation.clone(),
        home,
        session.clone(),
    ));
    // Its end may have come meanwhile, when there was nothing here to close.
    if over.is_cancelled() {
        session.closer.close(Outcome::TargetUnavailable);
        return Err(BrokerError::refused(Outcome::TargetUnavailable));
    }
    Ok(session)
}

/// Both paths use the same authenticated subscription, checks and delivery
/// identity. A duplicate is dropped at the receiving link (§18.7).
async fn send_delivery<P, J>(
    shared: &Shared<P, J>,
    federation: &Federation,
    session: &Session,
    frame: &Frame,
) -> bool {
    let device = session.caller.address();
    let Ok(bytes) = frame.encode() else {
        return false;
    };
    let route = Route::new(
        federation.id,
        message_id(
            "ratatoskr.federation.deliver",
            &[
                device.0.as_bytes(),
                device.1.as_bytes(),
                session.id.as_bytes(),
                &bytes,
            ],
        ),
    );
    let deliver = PeerMessage::Deliver {
        route,
        device,
        frame: frame.clone(),
    };
    let peer = federation
        .proxied
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&device)
        .filter(|entry| entry.session.id == session.id)
        .and_then(|entry| entry.peers.first().copied());
    let Some(peer) = peer else { return false };
    tokio::select! {
        sent = federation.send(peer, deliver) => sent,
        () = session.closer.closed() => false,
        () = shared.cancel.cancelled() => false,
    }
}

/// Bounded per live proxied session. Do not wait for the space actor inside
/// its fan-out task. The ordinary pump may itself be waiting on a full link.
async fn urgent_ends<P, J>(
    shared: Arc<Shared<P, J>>,
    federation: Arc<Federation>,
    session: Arc<Session>,
    mut queue: mpsc::Receiver<Urgent>,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    loop {
        let (recipient, item) = tokio::select! {
            next = queue.recv() => match next {
                Some(next) => next,
                None => break,
            },
            () = session.closer.closed() => break,
            () = shared.cancel.cancelled() => break,
        };
        let joins = crate::session::wake_joins(&session.selection);
        let Ok(Some(frame)) = item.frame_for(recipient, joins) else {
            continue;
        };
        if session.current(&shared, false).await.is_err() {
            continue;
        }
        let checked =
            crate::session::delivery_allowed(&shared, item.space, vec![item.seq], recipient).await;
        // A held message has lost its content since: the ordinary delivery brings its position.
        use crate::wire::ViewClass::{Header, Skip};
        let whole = |class: &_| !matches!(class, Skip | Header);
        if checked.is_ok_and(|classes| classes.first().is_some_and(whole))
            && !send_delivery(&shared, &federation, &session, &frame).await
        {
            break;
        }
    }
}

/// Send a proxied session's deliveries to the device's home broker, waiting when its link is
/// busy (the session then lags and catches up by cursor, like any slow session). When the
/// session ends on its own (it expired, or its store reads failed) the home broker hears of it.
async fn pump<P, J>(
    shared: Arc<Shared<P, J>>,
    federation: Arc<Federation>,
    home: SessionId,
    session: Arc<Session>,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let device = session.caller.address();
    let mut delivery_changed = session.delivery_changed.subscribe();
    let expiry = Duration::from_millis(session.expires.saturating_since(shared.now()).as_millis());
    let expired = tokio::time::sleep(expiry);
    tokio::pin!(expired);
    let on_its_own = 'serve: loop {
        let frames = match session
            .ready_frames(&shared, shared.limits.catch_up_page)
            .await
        {
            Ok(frames) => frames,
            Err(error) => {
                note!(
                    Warn,
                    Step::Delivery,
                    "a proxied session cannot be read on; it ends",
                    device = device.1,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                break true;
            }
        };
        for frame in &frames {
            let sent = send_delivery(&shared, &federation, &session, frame).await;
            if !sent {
                break 'serve true;
            }
        }
        if !frames.is_empty() {
            continue;
        }
        let pending = session.delivery_pending().await;
        tokio::select! {
            () = tokio::time::sleep(crate::session::DELIVERY_RETRY), if pending => {}
            _ = delivery_changed.changed() => {}
            live = session.next_live(), if !pending => match live {
                Some(live) => session.absorb(live).await,
                None => break true,
            },
            () = &mut expired => break true,
            () = session.closer.closed() => break false,
            () = shared.cancel.cancelled() => break false,
        }
    };
    let ended = {
        let mut proxied = federation.proxied.lock().unwrap_or_else(|e| e.into_inner());
        if proxied
            .get(&device)
            .is_some_and(|entry| entry.session.id == session.id)
        {
            proxied.remove(&device)
        } else {
            None
        }
    };
    session.closer.close(Outcome::TimedOut);
    federation.sessions.end(&shared, &session);
    if on_its_own && let Some(ended) = ended {
        for peer in ended.peers {
            federation.notify(
                peer,
                PeerMessage::Ended {
                    device,
                    session: home,
                },
            );
        }
    }
}

#[derive(Default)]
struct MirrorDelay {
    until: Option<tokio::time::Instant>,
    seconds: u64,
}
impl MirrorDelay {
    fn arm(&mut self, minimum: u64) -> Duration {
        self.seconds = (2 * self.seconds).clamp(minimum, 300);
        let wait = Duration::from_secs(self.seconds);
        self.until = Some(tokio::time::Instant::now() + wait);
        wait
    }
    fn ready(&self) -> bool {
        self.until.is_none_or(|t| tokio::time::Instant::now() >= t)
    }
    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Run a step of the journal mirror that reads, seals or writes on the compute pool. While that is
/// full the step waits: the mirror is never so urgent that it ends for lack of room.
async fn mirror_work<P, J, T, F>(shared: &Shared<P, J>, job: F) -> BrokerResult<T>
where
    F: FnOnce() -> BrokerResult<T> + Send + 'static,
    T: Send + 'static,
{
    let job = Arc::new(Mutex::new(Some(job)));
    loop {
        let work = job.clone();
        let taken = shared.journals.compute().submit(move || {
            let job = work.lock().unwrap_or_else(PoisonError::into_inner).take();
            job.ok_or(BrokerError::Failed("mirror step taken twice"))?()
        });
        match taken {
            Ok(pending) => return pending.await?,
            Err(rtk_crypto::PoolError::Saturated) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// One worker per authenticated link (§19). Journal reads, signatures and durable writes
/// never run in the connection loop. At most one entry is being assembled in either direction.
async fn mirror_link<P, J>(
    shared: Arc<Shared<P, J>>,
    federation: Arc<Federation>,
    peer: BrokerId,
    gate: Arc<LinkReady>,
    mut incoming: mpsc::Receiver<(PeerMessage, Option<tokio::sync::OwnedSemaphorePermit>)>,
    out: mpsc::Sender<PeerMessage>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use crate::mirror;
    let Some(pin) = federation.peers.get(&peer) else {
        return Ok(());
    };
    if federation
        .cluster
        .get()
        .is_some_and(|members| members.contains(&peer))
    {
        return Ok(());
    }
    // The link came up under the key the partner uses now, so nothing changes while it lasts.
    let known = federation.followed.known();
    let mut replica = mirror::Replica::new(&shared.mirror_directory, pin.key, known.clone());
    let mut offered = BTreeMap::new();
    let mut waiting = None;

    let mut retry = tokio::time::interval(Duration::from_secs(1));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut request = None;
    let mut serial = 0u64;
    let mut offer_delay = MirrorDelay::default();
    let mut pull_delay = MirrorDelay::default();
    let mut missing = 0;
    loop {
        let (message, budget) = tokio::select! {
            () = gate.offer.notified(), if waiting.is_none() || offer_delay.ready() => (None,None),
            _ = retry.tick() => {
                if waiting.is_some() && offer_delay.ready() {
                    gate.offer.notify_one();
                }
                if replica.want().is_none() || !gate.outgoing.load(Ordering::Acquire) || !pull_delay.ready() {
                    continue;
                }
                if request.take().is_some() {
                    replica.rotate();
                    let _=out.send(replica.progress(Some(mirror::Problem::MissingEntry))).await;
                }
                (Some(PeerMessage::Ping),None)
            }
            message = incoming.recv() => {
                let (message, permit)=message.ok_or(BrokerError::Failed("mirror link ended"))?;
                (Some(message),permit)
            }
        };
        federation.require_trust(peer)?;
        let mut history = Vec::new();
        let message = if let Some(PeerMessage::JournalPart {
            checkpoint: true,
            bytes,
            ..
        }) = message
        {
            let Ok((heads, steps)) = crate::wire::decode::<(
                crate::WitnessedHeads,
                Vec<Signed<mirror::Succession>>,
            )>(&bytes) else {
                let _ = out
                    .send(replica.progress(Some(mirror::Problem::Checkpoint)))
                    .await;
                continue;
            };
            history = steps;
            Some(PeerMessage::JournalHeads(Box::new(heads)))
        } else {
            message
        };
        match message {
            None => {
                offer_delay.arm(5);
                let Some(source) = shared.publisher.clone() else {
                    continue;
                };
                let heads =
                    match crate::space::run_compute(&shared, move || source.retained_heads()).await
                    {
                        Ok(Some(heads)) => heads,
                        Ok(None) => continue,
                        Err(error) => {
                            note!(
                                Warn,
                                Step::Journal,
                                "retrying retained journal heads",
                                peer,
                                outcome = error.outcome(),
                                development_detail = rtk_env::log::causes(&error)
                            );
                            waiting = Some([0; 32]);
                            continue;
                        }
                    };
                let bytes = crate::wire::encode(&heads)?;

                offered = mirror::streams(&heads)
                    .map(|(kind, h)| ((kind, h.scope), h.position))
                    .collect();
                waiting = Some(rtk_crypto::sha256(&bytes));
                let state = shared
                    .mirror_directory
                    .parent()
                    .ok_or(BrokerError::Failed("broker directory"))?
                    .to_owned();
                let steps = mirror_work(&shared, move || mirror::steps(&state)).await?;
                if !steps.is_empty() || bytes.len() > mirror::PART {
                    let bundle = crate::wire::encode(&(&heads, steps))?;
                    if bundle.len() > mirror::MAX_HEADS {
                        let directory = shared.mirror_directory.clone();
                        let now = shared.now();
                        let _ = mirror_work(&shared, move || {
                            mirror::report(
                                &directory,
                                peer,
                                0,
                                0,
                                Some(mirror::Problem::Limit),
                                now,
                            )
                        })
                        .await;
                        note!(
                            Warn,
                            Step::Journal,
                            "journal checkpoint exceeds mirror allocation",
                            peer
                        );
                        continue;
                    }
                    for part in mirror::fragments(&bundle, true) {
                        if out.send(part).await.is_err() {
                            return Ok(());
                        }
                    }
                } else if out
                    .send(PeerMessage::JournalHeads(Box::new(heads)))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
            }
            Some(PeerMessage::MirrorStatus {
                stored,
                target,
                problem,
            }) => {
                let directory = shared.mirror_directory.clone();
                let now = shared.now();
                let _ = mirror_work(&shared, move || {
                    mirror::report(&directory, peer, stored, target, problem, now)
                })
                .await;
            }
            Some(PeerMessage::JournalStored(digest)) => {
                if waiting == Some(digest) {
                    waiting = None;
                    offer_delay.reset();
                }
            }
            Some(PeerMessage::JournalHeads(heads)) => {
                if !gate.incoming.load(Ordering::Acquire)
                    || !pin.kt.values().any(|p| {
                        known.log_leads(&p.log_key, &heads.log_key) && p.witnesses == heads.policy
                    })
                {
                    let _ = out
                        .send(replica.progress(Some(mirror::Problem::Checkpoint)))
                        .await;
                    continue;
                }
                let now = shared.now();
                let digest = rtk_crypto::sha256(&crate::wire::encode(&heads)?);
                let (state, result) = mirror_work(&shared, move || {
                    let result = replica.begin(&heads, &history, now);
                    Ok((replica, result))
                })
                .await?;
                replica = state;
                if let Err(error) = result {
                    let reason = match error {
                        BrokerError::Config(_) | BrokerError::Failed(_) => mirror::Problem::Storage,
                        _ => mirror::Problem::Checkpoint,
                    };
                    note!(
                        Warn,
                        Step::Journal,
                        "mirror checkpoint unavailable",
                        peer,
                        outcome = error.outcome(),
                        development_detail = rtk_env::log::causes(&error)
                    );
                    let _ = out.send(replica.progress(Some(reason))).await;
                    continue;
                }
                if request.is_some_and(|(_, cursor)| replica.want() != Some(cursor)) {
                    request = None;
                    pull_delay.reset();
                }
                let _ = out.send(replica.progress(None)).await;
                if out.send(PeerMessage::JournalStored(digest)).await.is_err() {
                    return Ok(());
                }
            }
            Some(PeerMessage::JournalNext {
                request_id,
                evidence,
                after,
            }) => {
                if offered
                    .get(&(evidence, after.scope))
                    .is_none_or(|n| *n <= after.position)
                    || shared.journals.require_not_fail_closed().is_err()
                {
                    continue;
                }
                let journal = if evidence {
                    &shared.journals.evidence
                } else {
                    &shared.journals.authority
                };
                let end = offered[&(evidence, after.scope)];
                let mut head = after;
                let mut sealed = request_id.to_be_bytes().to_vec();
                // Bound both entries and bytes, even for a large single record.
                let entries = journal
                    .read_page(
                        head.scope,
                        head.position + 1,
                        mirror::BATCH as usize,
                        mirror::PART,
                    )
                    .await
                    .unwrap_or_default();
                for entry in entries {
                    if head.position == end || sealed.len() >= mirror::PART {
                        break;
                    }
                    let next = head.position + 1;
                    if entry.prev_hash() != head.hash || entry.position() != next {
                        break;
                    }
                    head = entry.head();
                    let keys = shared.keys.clone();
                    let proof = match crate::compact::name_of(&entry).filter(|_| !evidence) {
                        Some(name) => match journal.beside(head.scope, vec![name]).await {
                            Ok(found) => found.into_iter().next().flatten(),
                            // A copy without it would pass for one whose members agreed.
                            Err(error) => {
                                note!(
                                    Warn,
                                    Step::Journal,
                                    "the proof beside a journal entry could not be read for a mirror",
                                    peer,
                                    outcome = rtk_types::HasOutcome::outcome(&error)
                                );
                                break;
                            }
                        },
                        None => None,
                    };
                    let bytes = mirror_work(&shared, move || {
                        mirror::seal(&keys, evidence, &entry, proof)
                    })
                    .await?;
                    if sealed.len() + bytes.len() + 10 > mirror::MAX_SEALED {
                        break;
                    }
                    rtk_codec::write_bytes(&mut sealed, &bytes);
                }
                if sealed.len() == 8 {
                    note!(
                        Warn,
                        Step::Journal,
                        "journal entry unavailable or exceeds mirror allocation",
                        peer
                    );
                }
                for part in mirror::fragments(&sealed, false) {
                    if out.send(part).await.is_err() {
                        return Ok(());
                    }
                }
            }
            Some(PeerMessage::JournalPart { bytes: entry, .. }) => {
                let Some((id, cursor)) = request else {
                    continue;
                };
                let Some(tag) = entry.first_chunk::<8>() else {
                    continue;
                };
                if u64::from_be_bytes(*tag) != id || replica.want() != Some(cursor) {
                    continue;
                }

                if entry.len() == 8 {
                    request = None;
                    replica.rotate();
                    pull_delay.reset();
                    // Give every other scope a turn before waiting on a failed round.
                    missing += 1;
                    if missing >= replica.pending_count() {
                        missing = 0;
                        pull_delay.arm(5);
                    }
                    let _ = out
                        .send(replica.progress(Some(mirror::Problem::MissingEntry)))
                        .await;
                    continue;
                }
                let (state, result) = mirror_work(&shared, move || {
                    let result = replica.keep(&entry[8..]);
                    Ok((replica, result))
                })
                .await?;
                replica = state;
                if let Err(error) = result {
                    note!(
                        Warn,
                        Step::Journal,
                        "mirror entry not retained; retrying",
                        peer,
                        outcome = error.outcome(),
                        development_detail = rtk_env::log::causes(&error)
                    );
                    request = None;
                    replica.rotate();
                    let problem = match error {
                        BrokerError::Config(_) | BrokerError::Failed(_) => mirror::Problem::Storage,
                        _ => mirror::Problem::Entry,
                    };
                    let _ = out.send(replica.progress(Some(problem))).await;
                    continue;
                }
                missing = 0;
                pull_delay.reset();
                let _ = out.send(replica.progress(None)).await;
                request = None;
            }
            _ => {}
        }
        // Release the prior bundle before a fast peer can answer our next pull.
        drop(budget);
        if gate.outgoing.load(Ordering::Acquire)
            && let Some((evidence, after)) = replica.want()
            && pull_delay.ready()
            && request.is_none()
        {
            // Allow a cold object-store walk before expiring the request.
            pull_delay.arm(60);
            serial = serial.wrapping_add(1);
            request = Some((serial, (evidence, after)));
            if out
                .send(PeerMessage::JournalNext {
                    request_id: serial,
                    evidence,
                    after,
                })
                .await
                .is_err()
            {
                return Ok(());
            }
        }
    }
}

/// An offline owner uses the same pinned transport but never joins the running routes.
pub(crate) struct Fetch(Wire);

impl Fetch {
    pub(crate) async fn connect(
        config: &crate::BrokerConfig,
        name: &str,
        keys: &crate::BrokerKeys,
    ) -> BrokerResult<(Self, crate::WitnessedHeads, crate::mirror::Coverage)> {
        use rtk_env::Clock;
        let mut settings = crate::launch::federation(config)?.ok_or_else(BrokerError::not_found)?;
        settings.peers.retain(|peer| peer.name == name);
        let [pin] = settings.peers.as_slice() else {
            return Err(BrokerError::Config(
                "name one pinned federation partner".into(),
            ));
        };
        let pinned = pin.key;
        let url = pin.url();
        let clock = Arc::new(rtk_env::SystemClock);
        let max_staleness = config.security_bounds()?.kt_max_staleness();
        let links = Federation::new(
            settings,
            clock.clone(),
            max_staleness,
            Arc::new(Sessions::new(1)),
            Arc::new(Router::default()),
            crate::wire::Forwarder {
                key: keys.signing().verifying_key(),
                statement: rtk_kt::sign_operator_statement(
                    crate::launch::operator_statement(&config.operator),
                    keys.signing(),
                )?,
            },
            keys.node_id(),
            Arc::new(PartnerKeys::open(
                &config.state.dir.join(crate::mirror::DIRECTORY),
            )?),
            &[],
        )?;
        let peer = links.followed.with(|known| known.name(&pinned));
        if links.require_trust(peer).is_err() {
            for (_, org, source, network) in &links.logs {
                let (mut pin, old) = links.checkpoint_input(peer, *org)?;
                let (note, proof) = source.head_after(network, old.head()).await?;
                pin.checkpoint = note;
                let fresh = pin.verify(Some(&old), &proof, clock.now(), max_staleness)?;
                links.update_checkpoint(peer, *org, &old, fresh)?;
            }
            links.require_trust(peer)?;
        }
        let destination =
            rtk_net::Destination::parse(&url).map_err(|_| BrokerError::Failed("mirror address"))?;
        let ws = links
            .networks
            .get(&peer)
            .ok_or(BrokerError::Failed("mirror address"))?
            .connect_websocket(destination, link_limits(), rtk_net::SendProgress::default())
            .await
            .map_err(|_| BrokerError::Failed("mirror connection"))?;
        let mut exporter = [0; 32];
        ws.export_keying_material(&mut exporter, crate::server::EXPORTER_LABEL, None)
            .map_err(|_| BrokerError::Failed("mirror TLS"))?;
        let mut wire = Wire::Out(Box::new(ws));
        let hello = PeerHello {
            from: keys.broker_id(),
            to: links.present_id(peer),
            exporter,
            at: clock.now(),
            key_changes: crate::KeyNews::offline(keys, crate::launch::KT_ORIGIN)?,
        };
        wire.send(&PeerMessage::FetchJournals(Signed::sign(
            hello,
            keys.signing(),
        )?))
        .await?;
        let Some((PeerMessage::Hello(reply), _)) = wire.recv().await else {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        };
        let news = verify_hello(
            &links,
            &reply,
            exporter,
            keys,
            clock.now(),
            config.limits.replay_window_ms,
        )?;
        if let Some(news) = news {
            links
                .followed
                .follow(&news, &links.entries(), clock.now(), max_staleness)?;
        }
        named_and_trusted(&links, &reply)?;
        let mut reader = Self(wire);
        let bytes = reader.parts(true).await?;
        let Some((PeerMessage::JournalCoverage(coverage), _)) = reader.0.recv().await else {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        };
        Ok((reader, crate::wire::decode(&bytes)?, coverage))
    }

    pub(crate) async fn ready(&mut self) -> BrokerResult<()> {
        tokio::time::timeout(HEARTBEAT, self.0.send(&PeerMessage::FetchEntries))
            .await
            .map_err(|_| BrokerError::Failed("partner request deadline"))?
    }

    pub(crate) async fn parts(&mut self, heads: bool) -> BrokerResult<Vec<u8>> {
        let mut parts = crate::mirror::Parts::default();
        while let Some((
            PeerMessage::JournalPart {
                checkpoint,
                first,
                last,
                bytes,
            },
            _,
        )) = self.0.recv().await
        {
            if checkpoint != heads {
                break;
            }
            if let Some(entry) = parts.add(first, last, bytes, heads)? {
                return Ok(entry);
            }
        }
        Err(BrokerError::refused(Outcome::JournalUnavailable))
    }
}

fn preparation_timeout(streams: usize) -> Duration {
    // Allow for verification of current, independent and interrupted heads,
    // but bound the time a disconnected owner can occupy its recovery slot.
    HEARTBEAT
        .saturating_add(Duration::from_secs(streams as u64))
        .min(Duration::from_secs(120))
}

async fn serve_copy<P, J>(
    shared: &Shared<P, J>,
    federation: &Federation,
    peer: BrokerId,
    file: std::path::PathBuf,
    mut wire: Wire,
) -> BrokerResult<()> {
    use crate::mirror;
    let (heads, coverage) = mirror_work(shared, {
        let file = file.clone();
        move || mirror::offer(&file)
    })
    .await?;
    let heads = Box::new(heads);
    let streams: Vec<_> = mirror::streams(&heads).collect();

    for part in mirror::fragments(&crate::wire::encode(&heads)?, true) {
        tokio::time::timeout(HEARTBEAT, wire.send(&part))
            .await
            .map_err(|_| BrokerError::Failed("partner copy progress deadline"))??;
    }
    let available = coverage.caught_up;
    tokio::time::timeout(
        HEARTBEAT,
        wire.send(&PeerMessage::JournalCoverage(coverage)),
    )
    .await
    .map_err(|_| BrokerError::Failed("partner offer deadline"))??;
    // Do not start an entry write while the owner verifies the signed checkpoints.
    let preparation = preparation_timeout(streams.len());
    if !available
        || !matches!(
            tokio::time::timeout(preparation, wire.recv()).await,
            Ok(Some((PeerMessage::FetchEntries, _)))
        )
    {
        return Ok(());
    }
    let mut reader = mirror_work(shared, move || mirror::Reader::open(&file)).await?;
    for (kind, end) in streams {
        for position in 1..=end.position {
            federation.require_trust(peer)?;
            let bytes;
            (reader, bytes) = mirror_work(shared, move || {
                let bytes = reader.read(kind, end.scope, position)?;
                Ok::<_, BrokerError>((reader, bytes))
            })
            .await?;
            for part in mirror::fragments(&bytes, false) {
                tokio::time::timeout(HEARTBEAT, wire.send(&part))
                    .await
                    .map_err(|_| BrokerError::Failed("partner copy progress deadline"))??;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod mirror_tests {
    use super::*;

    #[test]
    fn mirror_preparation_has_a_deadline_even_for_many_spaces() {
        assert_eq!(preparation_timeout(1).as_secs(), 11);
        assert_eq!(preparation_timeout(2_000).as_secs(), 120);
    }

    #[test]
    fn mirror_budget_and_delays_are_bounded() {
        let room = Room::new();
        let _page = room.page.try_acquire().unwrap();
        let _checkpoint = room.checkpoint.try_acquire().unwrap();
        let _reply = room.reply.try_acquire().unwrap();
        for limit in [&room.page, &room.checkpoint, &room.reply] {
            assert!(limit.try_acquire().is_err());
        }
        let mut pause = MirrorDelay::default();
        let delays: Vec<_> = (0..9).map(|_| pause.arm(5).as_secs()).collect();
        assert_eq!(delays, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
        pause.reset();
        assert_eq!(pause.arm(5).as_secs(), 5);
    }

    #[test]
    fn mirror_fetch_places_are_per_partner_and_released_on_drop() {
        let a = Room::new();
        let b = Room::new();
        let held = a.fetch.try_acquire().unwrap();
        assert!(a.fetch.try_acquire().is_err());
        assert!(b.fetch.try_acquire().is_ok());
        assert_eq!(a.all.available_permits(), IN_FLIGHT);
        drop(held);
        assert!(a.fetch.try_acquire().is_ok());
    }

    #[test]
    fn mirror_retry_delays_are_bounded() {
        let mut pause = MirrorDelay::default();
        let delays: Vec<_> = (0..5).map(|_| pause.arm(60).as_secs()).collect();
        assert_eq!(delays, [60, 120, 240, 300, 300]);
        pause.reset();
        assert_eq!(pause.arm(60).as_secs(), 60);
    }
}
