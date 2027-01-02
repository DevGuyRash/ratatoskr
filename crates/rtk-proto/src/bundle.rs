//! Bundles (§5.1): signed frames as a file or a sequence of QR codes, for offline transport.
//!
//! A bundle is transport, not authority: its items are validated exactly as network delivery
//! would validate them, and whoever carries it sees headers and never content. A decoded file is
//! an [`UnverifiedBundle`] that shows neither stamp nor items until the exporter's signature on
//! the manifest verifies and yields a [`Bundle`]. Freshness is not
//! portable, so every bundle carries the exporter's high-water marks in a signed
//! [`FreshnessStamp`]; the importer compares them with its own ([`FreshnessStamp::rolled_back`],
//! [`FreshnessStamp::contradicted`], [`FreshnessStamp::missing`]).
//!
//! Limits (§5.1, §25 C1): at most 256 MiB, at most 100,000 items, at most 256 QR parts per
//! sequence, and QR reassembly within 10 minutes. The parser checks the size before reading, and
//! the item count while reading the item list, before any item is decoded; a violation is
//! `bound-violated:<parameter>` and nothing is returned, so nothing can be partially applied.

use rtk_codec::Limits;
use rtk_crypto::{SigningKey, VerifyingKey};
use rtk_types::defaults::{
    BUNDLE_MAX_ITEMS, BUNDLE_MAX_QR_PARTS, BUNDLE_MAX_SIZE, BUNDLE_REASSEMBLY_TIMEOUT,
};
use rtk_types::{DeviceId, Generation, Param, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::ProtoError;
use crate::body::SecretPayload;
use crate::frame::{Deliver, SendMessage};
use crate::sign::{Signed, Statement, classes, tagged_digest};

/// The bundle size limit in bytes.
pub const MAX_BUNDLE_LEN: usize = BUNDLE_MAX_SIZE as usize;
/// The item count limit.
pub const MAX_BUNDLE_ITEMS: usize = BUNDLE_MAX_ITEMS as usize;
/// The QR part count limit per sequence.
pub const MAX_QR_PARTS: usize = BUNDLE_MAX_QR_PARTS as usize;
/// The largest encoded QR part accepted (a version-40 QR code holds 2,953 bytes).
pub const MAX_QR_PART_LEN: usize = 4096;

/// A feed's head: its last position and the hash there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedHead {
    /// The last position.
    pub position: u64,
    /// The hash at that position.
    pub hash: [u8; 32],
}

/// A key-transparency tree head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtTreeHead {
    /// The tree size.
    pub tree_size: u64,
    /// The root hash.
    pub root_hash: [u8; 32],
}

/// The exporter's high-water marks at export time: exactly the six §5.1 fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessStamp {
    /// Sequencer generation.
    pub sequencer_generation: Generation,
    /// Policy generation.
    pub policy_generation: Generation,
    /// Burn-feed head.
    pub burn_feed_head: FeedHead,
    /// Revocation-feed head.
    pub revocation_feed_head: FeedHead,
    /// KT head.
    pub kt_head: KtTreeHead,
    /// Export time.
    pub exported_at: Timestamp,
}

/// An endpoint's own high-water marks; a restored device has none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HighWaterMarks {
    /// Sequencer generation.
    pub sequencer_generation: Option<Generation>,
    /// Policy generation.
    pub policy_generation: Option<Generation>,
    /// Burn-feed head.
    pub burn_feed_head: Option<FeedHead>,
    /// Revocation-feed head.
    pub revocation_feed_head: Option<FeedHead>,
    /// KT head.
    pub kt_head: Option<KtTreeHead>,
}

/// One of the five marks a stamp is compared on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mark {
    /// Sequencer generation.
    SequencerGeneration,
    /// Policy generation.
    PolicyGeneration,
    /// Burn-feed head.
    BurnFeed,
    /// Revocation-feed head.
    RevocationFeed,
    /// KT head.
    Kt,
}

/// How an endpoint's head stands against a stamp's head at the same feed.
enum Standing {
    /// The endpoint's head is behind or equal: the stamp is no older than the endpoint.
    Current,
    /// The endpoint's head is ahead of the stamp's: applying the stamp would roll it back.
    Ahead,
    /// Both heads are at one position with different hashes: two histories, a fork.
    Forked,
}

fn standing(endpoint: Option<(u64, [u8; 32])>, stamp: (u64, [u8; 32])) -> Standing {
    match endpoint {
        Some((position, _)) if position > stamp.0 => Standing::Ahead,
        Some((position, hash)) if position == stamp.0 && hash != stamp.1 => Standing::Forked,
        _ => Standing::Current,
    }
}

impl FreshnessStamp {
    /// Each mark's standing, in the order of [`Mark`]: the generations compare as integers, the
    /// feed heads as `(position, hash)` and the KT head as `(tree size, root hash)`.
    fn standings(&self, endpoint: &HighWaterMarks) -> [(Mark, Standing); 5] {
        let integer = |held: Option<Generation>, stamped: Generation| match held {
            Some(held) if held > stamped => Standing::Ahead,
            _ => Standing::Current,
        };
        let feed = |held: Option<FeedHead>, stamped: FeedHead| {
            standing(
                held.map(|h| (h.position, h.hash)),
                (stamped.position, stamped.hash),
            )
        };
        [
            (
                Mark::SequencerGeneration,
                integer(endpoint.sequencer_generation, self.sequencer_generation),
            ),
            (
                Mark::PolicyGeneration,
                integer(endpoint.policy_generation, self.policy_generation),
            ),
            (
                Mark::BurnFeed,
                feed(endpoint.burn_feed_head, self.burn_feed_head),
            ),
            (
                Mark::RevocationFeed,
                feed(endpoint.revocation_feed_head, self.revocation_feed_head),
            ),
            (
                Mark::Kt,
                standing(
                    endpoint.kt_head.map(|h| (h.tree_size, h.root_hash)),
                    (self.kt_head.tree_size, self.kt_head.root_hash),
                ),
            ),
        ]
    }

    /// The marks importing this bundle's state would not move forward: the endpoint holds a
    /// higher mark than the stamp, or a feed or KT head at the stamp's own position with a
    /// different hash (a fork, also reported by [`Self::contradicted`]). The bundle is
    /// `bundle-stale` there and its content is history only; an authority-bearing item is never
    /// applied against such a mark.
    pub fn rolled_back(&self, endpoint: &HighWaterMarks) -> Vec<Mark> {
        self.standings(endpoint)
            .into_iter()
            .filter(|(_, standing)| !matches!(standing, Standing::Current))
            .map(|(mark, _)| mark)
            .collect()
    }

    /// The marks where the endpoint and the stamp name one position but different hashes: the
    /// exporter, or whoever carried the bundle, presents a history that contradicts the
    /// endpoint's own (an equivocated burn or revocation feed, or a KT split view). Never a
    /// matter of staleness, so the importer reports it as a contradiction.
    pub fn contradicted(&self, endpoint: &HighWaterMarks) -> Vec<Mark> {
        self.standings(endpoint)
            .into_iter()
            .filter(|(_, standing)| matches!(standing, Standing::Forked))
            .map(|(mark, _)| mark)
            .collect()
    }

    /// The marks the endpoint has no value for: its content is `offline-stale` until it
    /// synchronizes them from an authoritative source.
    pub fn missing(endpoint: &HighWaterMarks) -> Vec<Mark> {
        let mut marks = Vec::new();
        if endpoint.sequencer_generation.is_none() {
            marks.push(Mark::SequencerGeneration);
        }
        if endpoint.policy_generation.is_none() {
            marks.push(Mark::PolicyGeneration);
        }
        if endpoint.burn_feed_head.is_none() {
            marks.push(Mark::BurnFeed);
        }
        if endpoint.revocation_feed_head.is_none() {
            marks.push(Mark::RevocationFeed);
        }
        if endpoint.kt_head.is_none() {
            marks.push(Mark::Kt);
        }
        marks
    }
}

/// One item of a bundle (§5.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BundleItem {
    /// A sequenced item with its broker annotation: an application message or an MLS commit.
    Sequenced(Deliver),
    /// Canonical NoticeDeliver, including the sequencer's original signature
    /// and any burn proof (§5.1, §18.4). Its schema lives with the broker.
    BrokerNotice(#[serde(with = "serde_bytes")] Vec<u8>),
    /// An MLS Welcome, HPKE-encrypted to the invitee.
    Welcome {
        /// The space.
        space: SpaceId,
        /// The invited device.
        invitee: DeviceId,
        /// The Welcome.
        #[serde(with = "serde_bytes")]
        mls: Vec<u8>,
    },
    /// A secret's envelopes, sealed to custodian keys.
    Secret(SecretPayload),
    /// An outbound item addressed to the sequencer without its sender's own signature over it,
    /// as earlier exports wrote it: it carries no authority by itself, and nothing relays it.
    Outbound(SendMessage),
    /// An outbound send addressed to the sequencer, signed whole by the exporting device (header,
    /// MLS message and device generation alike), so whoever carries the bundle can submit it and
    /// change none of it. It carries no authority by itself: the sequencer checks it exactly as a
    /// send from that device.
    SignedOutbound(Signed<SendMessage>),
    /// A membership commit addressed to the sequencer, signed whole by the exporting device with whom
    /// it adds and removes and the evidence for that, which the sequencer needs to take it. As
    /// authority it is what [`Self::SignedOutbound`] is. Its schema lives with the broker.
    SignedCommit(#[serde(with = "serde_bytes")] Vec<u8>),
    /// The same HPKE-sealed Welcome and bindings as the introduction service (§5.1).
    SealedWelcome {
        introduction: rtk_types::IntroductionId,
        invitee: DeviceId,
        #[serde(with = "serde_bytes")]
        sealed: Vec<u8>,
    },
}

impl Statement for SendMessage {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        classes::BUNDLE_OUTBOUND
    }
}

/// The signed head of a bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    /// The exporting device.
    pub exporter: DeviceId,
    /// The space the bundle carries.
    pub space: SpaceId,
    /// The freshness stamp.
    pub stamp: FreshnessStamp,
    /// This bundle's number in a split export, from 1.
    pub number: u32,
    /// How many numbered bundles the export has.
    pub count: u32,
    /// The number of items.
    pub items: u32,
    /// Digest of the encoded item list.
    pub items_digest: [u8; 32],
}

impl Statement for BundleManifest {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        classes::BUNDLE_MANIFEST
    }
}

/// A bundle whose manifest signature has verified: only such a bundle exposes its stamp and its
/// items. [`Bundle::seal`] builds one from the exporter's own key; [`UnverifiedBundle::verify`]
/// yields one from a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    manifest: Signed<BundleManifest>,
    exporter_proof: Vec<u8>,
    items: Vec<BundleItem>,
}

/// A parsed bundle file whose manifest signature has not been verified. Its stamp and items are
/// an attacker's until [`Self::verify`] succeeds, so it exposes neither; only the claimed
/// exporter and space, which let the importer find the key to verify under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedBundle {
    manifest: Signed<BundleManifest>,
    exporter_proof: Vec<u8>,
    items: Vec<BundleItem>,
}

#[derive(Serialize, Deserialize)]
struct BundleWire {
    manifest: Signed<BundleManifest>,
    /// See [`Bundle::proving_exporter`].
    #[serde(with = "serde_bytes", default, skip_serializing_if = "Vec::is_empty")]
    exporter_proof: Vec<u8>,
    items: Vec<ByteBuf>,
}

fn items_digest(items: &[ByteBuf]) -> Result<[u8; 32], ProtoError> {
    tagged_digest("ratatoskr.bundle.items", items)
}

impl Bundle {
    /// Build and sign bundle `number` of `count` for `space`. Refused when it would hold more
    /// than 100,000 items.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        exporter_key: &SigningKey,
        exporter: DeviceId,
        space: SpaceId,
        stamp: FreshnessStamp,
        number: u32,
        count: u32,
        items: Vec<BundleItem>,
    ) -> Result<Bundle, ProtoError> {
        if items.len() > MAX_BUNDLE_ITEMS {
            return Err(ProtoError::BoundViolated(Param::BundleMaxItems));
        }
        if number == 0 || number > count {
            return Err(ProtoError::Invalid("bundle number"));
        }
        let encoded = encode_items(&items)?;
        let manifest = BundleManifest {
            exporter,
            space,
            stamp,
            number,
            count,
            items: u32::try_from(items.len())
                .map_err(|_| ProtoError::BoundViolated(Param::BundleMaxItems))?,
            items_digest: items_digest(&encoded)?,
        };
        Ok(Bundle {
            manifest: Signed::sign(manifest, exporter_key)?,
            exporter_proof: Vec::new(),
            items,
        })
    }

    /// Say in the file how the exporting device came by the key that signed it, for an importer that
    /// knows its principal and not yet the device or the key (§4.5). The manifest does not cover
    /// `proof`: whatever is in it has to be signed by itself.
    pub fn proving_exporter(mut self, proof: Vec<u8>) -> Self {
        self.exporter_proof = proof;
        self
    }

    /// The manifest, with the freshness stamp the exporter signed.
    pub fn manifest(&self) -> &BundleManifest {
        &self.manifest.statement
    }

    /// The items.
    pub fn items(&self) -> &[BundleItem] {
        &self.items
    }

    /// Consume a verified bundle without duplicating its ciphertext in memory.
    pub fn into_items(self) -> Vec<BundleItem> {
        self.items
    }

    /// The bundle file. Refused when it would exceed 256 MiB.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let wire = BundleWire {
            manifest: self.manifest.clone(),
            exporter_proof: self.exporter_proof.clone(),
            items: encode_items(&self.items)?,
        };
        let bytes = rtk_codec::to_vec(&wire)?;
        if bytes.len() > MAX_BUNDLE_LEN {
            return Err(ProtoError::BoundViolated(Param::BundleMaxSize));
        }
        Ok(bytes)
    }
}

impl UnverifiedBundle {
    /// Parse a bundle file within the limits; the manifest's item count and digest must match.
    /// The manifest's signature is not checked here: call [`Self::verify`].
    pub fn decode(bytes: &[u8]) -> Result<UnverifiedBundle, ProtoError> {
        if bytes.len() > MAX_BUNDLE_LEN {
            return Err(ProtoError::BoundViolated(Param::BundleMaxSize));
        }
        let limits = Limits {
            max_size: MAX_BUNDLE_LEN,
            max_depth: Limits::DEFAULT.max_depth,
            max_seq_len: MAX_BUNDLE_ITEMS,
        };
        let wire: BundleWire = match rtk_codec::from_slice_with_limits(bytes, limits) {
            Ok(wire) => wire,
            Err(rtk_codec::Error::SequenceTooLong { .. }) => {
                return Err(ProtoError::BoundViolated(Param::BundleMaxItems));
            }
            Err(error) => return Err(error.into()),
        };
        let manifest = &wire.manifest.statement;
        if usize::try_from(manifest.items) != Ok(wire.items.len())
            || manifest.items_digest != items_digest(&wire.items)?
        {
            return Err(ProtoError::Invalid(
                "bundle items do not match the manifest",
            ));
        }
        if manifest.number == 0 || manifest.number > manifest.count {
            return Err(ProtoError::Invalid("bundle number"));
        }
        let mut items = Vec::with_capacity(wire.items.len());
        for item in &wire.items {
            let limits = Limits {
                max_size: item.len(),
                ..Limits::DEFAULT
            };
            items.push(rtk_codec::from_slice_with_limits(item, limits)?);
        }
        Ok(UnverifiedBundle {
            manifest: wire.manifest,
            exporter_proof: wire.exporter_proof,
            items,
        })
    }

    /// The device the manifest claims as exporter: where to look up the key for
    /// [`Self::verify`]. Unauthenticated.
    pub fn exporter(&self) -> DeviceId {
        self.manifest.statement.exporter
    }

    /// The space the manifest claims. Unauthenticated.
    pub fn space(&self) -> SpaceId {
        self.manifest.statement.space
    }

    /// What the file says about its exporter's key ([`Bundle::proving_exporter`]). Unauthenticated.
    pub fn exporter_proof(&self) -> &[u8] {
        &self.exporter_proof
    }

    /// Whether `key` signed the manifest, for an importer that knows several keys of the exporter.
    pub fn is_signed_by(&self, key: &VerifyingKey) -> bool {
        self.manifest.verify(key).is_ok()
    }

    /// Verify the manifest's signature under the exporting device's key. The items are covered
    /// by the signed digest checked at decode, so a verified bundle is exactly what the exporter
    /// signed.
    pub fn verify(self, exporter_key: &VerifyingKey) -> Result<Bundle, ProtoError> {
        self.manifest.verify(exporter_key)?;
        Ok(Bundle {
            manifest: self.manifest,
            exporter_proof: self.exporter_proof,
            items: self.items,
        })
    }
}

fn encode_items(items: &[BundleItem]) -> Result<Vec<ByteBuf>, ProtoError> {
    items
        .iter()
        .map(|item| Ok(ByteBuf::from(rtk_codec::to_vec(item)?)))
        .collect()
}

/// Bytes reserved in every bundle for the signed manifest and framing.
const MANIFEST_RESERVE: usize = 4096;

/// Split an export into consecutive groups that each fit one bundle of at most `max_len` bytes
/// and `max_items` items (use [`MAX_BUNDLE_LEN`] and [`MAX_BUNDLE_ITEMS`]); `rtk bundle export`
/// numbers them. Refused when a single item cannot fit.
pub fn split_export(
    items: Vec<BundleItem>,
    max_len: usize,
    max_items: usize,
) -> Result<Vec<Vec<BundleItem>>, ProtoError> {
    let budget = max_len.saturating_sub(MANIFEST_RESERVE);
    let mut groups = Vec::new();
    let mut current = Vec::new();
    let mut current_len = 0usize;
    for item in items {
        // Each item is a length-prefixed byte string inside the item list.
        let len = rtk_codec::to_vec(&item)?.len().saturating_add(10);
        if len > budget || max_items == 0 {
            return Err(ProtoError::BoundViolated(Param::BundleMaxSize));
        }
        if !current.is_empty() && (current_len + len > budget || current.len() == max_items) {
            groups.push(std::mem::take(&mut current));
            current_len = 0;
        }
        current_len += len;
        current.push(item);
    }
    if !current.is_empty() {
        groups.push(current);
    }
    Ok(groups)
}

/// One QR code of a bundle sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawQrPart")]
pub struct QrPart {
    sequence: [u8; 16],
    index: u16,
    total: u16,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

impl QrPart {
    /// Part `index` of `total` of sequence `sequence`. Refused when `total` is outside 1..=256, when
    /// `index` is not below it, or when the part's encoding, envelope included, would exceed
    /// [`MAX_QR_PART_LEN`]: a part that exists is a part [`Self::decode`] accepts.
    pub fn new(
        sequence: [u8; 16],
        index: u16,
        total: u16,
        data: Vec<u8>,
    ) -> Result<Self, ProtoError> {
        if total == 0 || usize::from(total) > MAX_QR_PARTS {
            return Err(ProtoError::BoundViolated(Param::BundleMaxQrParts));
        }
        if index >= total {
            return Err(ProtoError::Invalid("QR part index"));
        }
        let part = QrPart {
            sequence,
            index,
            total,
            data,
        };
        let len = rtk_codec::to_vec(&part)?.len();
        if len > MAX_QR_PART_LEN {
            return Err(ProtoError::FrameTooLarge {
                len,
                limit: MAX_QR_PART_LEN,
            });
        }
        Ok(part)
    }

    /// The sequence this part belongs to.
    pub fn sequence(&self) -> [u8; 16] {
        self.sequence
    }

    /// Its index.
    pub fn index(&self) -> u16 {
        self.index
    }

    /// The sequence's part count.
    pub fn total(&self) -> u16 {
        self.total
    }

    /// The part's bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The bytes one QR code carries.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rtk_codec::to_vec(self)?)
    }

    /// Decode one scanned QR code.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() > MAX_QR_PART_LEN {
            return Err(ProtoError::FrameTooLarge {
                len: bytes.len(),
                limit: MAX_QR_PART_LEN,
            });
        }
        let limits = Limits {
            max_size: MAX_QR_PART_LEN,
            ..Limits::DEFAULT
        };
        // Convert after decoding so a part count over the limit keeps its typed outcome.
        let raw: RawQrPart = rtk_codec::from_slice_with_limits(bytes, limits)?;
        raw.try_into()
    }
}

#[derive(Serialize, Deserialize)]
struct RawQrPart {
    sequence: [u8; 16],
    index: u16,
    total: u16,
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

impl TryFrom<RawQrPart> for QrPart {
    type Error = ProtoError;

    fn try_from(raw: RawQrPart) -> Result<Self, Self::Error> {
        QrPart::new(raw.sequence, raw.index, raw.total, raw.data)
    }
}

/// Cut a bundle file into QR parts of at most `part_data_len` bytes each. Refused when that
/// takes more than 256 parts, and when a part's encoding, envelope included, would exceed
/// [`MAX_QR_PART_LEN`], so no part is produced that a scanner's [`QrPart::decode`] refuses.
pub fn qr_parts(
    sequence: [u8; 16],
    bundle: &[u8],
    part_data_len: usize,
) -> Result<Vec<QrPart>, ProtoError> {
    if part_data_len == 0 {
        return Err(ProtoError::Invalid("QR part length"));
    }
    let chunks: Vec<&[u8]> = bundle.chunks(part_data_len).collect();
    let total = u16::try_from(chunks.len().max(1))
        .ok()
        .filter(|total| usize::from(*total) <= MAX_QR_PARTS)
        .ok_or(ProtoError::BoundViolated(Param::BundleMaxQrParts))?;
    if chunks.is_empty() {
        return Ok(vec![QrPart::new(sequence, 0, 1, Vec::new())?]);
    }
    chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            let index = u16::try_from(index).map_err(|_| ProtoError::Invalid("QR part index"))?;
            QrPart::new(sequence, index, total, chunk.to_vec())
        })
        .collect()
}

/// Reassembly of one QR sequence. Sans-I/O: the caller passes the time of each scan. A sequence
/// not complete within 10 minutes of its first part is refused and must be discarded.
#[derive(Debug)]
pub struct QrReassembly {
    sequence: [u8; 16],
    total: u16,
    started_at: Timestamp,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    len: usize,
}

impl QrReassembly {
    /// Start reassembling the sequence `first` belongs to, at `now`; the timeout runs from here.
    /// `first` is not added: pass it to [`Self::add`] like every other part.
    pub fn start(first: &QrPart, now: Timestamp) -> Self {
        QrReassembly {
            sequence: first.sequence,
            total: first.total,
            started_at: now,
            parts: vec![None; usize::from(first.total)],
            received: 0,
            len: 0,
        }
    }

    /// Whether the reassembly timeout has passed at `now`.
    pub fn expired(&self, now: Timestamp) -> bool {
        now.saturating_since(self.started_at) > BUNDLE_REASSEMBLY_TIMEOUT
    }

    /// Add a scanned part at `now`. Returns the bundle bytes once every part is in. Refused with
    /// `bound-violated:bundle-reassembly-timeout` after the timeout, and with
    /// `bound-violated:bundle-max-size` when the parts exceed 256 MiB; a part of another sequence
    /// or a conflicting duplicate is refused as invalid.
    pub fn add(&mut self, part: &QrPart, now: Timestamp) -> Result<Option<Vec<u8>>, ProtoError> {
        if self.expired(now) {
            return Err(ProtoError::BoundViolated(Param::BundleReassemblyTimeout));
        }
        if part.sequence != self.sequence || part.total != self.total {
            return Err(ProtoError::Invalid("QR part of another sequence"));
        }
        let slot = self
            .parts
            .get_mut(usize::from(part.index))
            .ok_or(ProtoError::Invalid("QR part index"))?;
        match slot {
            Some(existing) if *existing == part.data => {}
            Some(_) => return Err(ProtoError::Invalid("conflicting QR part")),
            None => {
                let len = self.len.saturating_add(part.data.len());
                if len > MAX_BUNDLE_LEN {
                    return Err(ProtoError::BoundViolated(Param::BundleMaxSize));
                }
                *slot = Some(part.data.clone());
                self.len = len;
                self.received += 1;
            }
        }
        if self.received < self.parts.len() {
            return Ok(None);
        }
        let mut bundle = Vec::with_capacity(self.len);
        for data in self.parts.iter().flatten() {
            bundle.extend_from_slice(data);
        }
        Ok(Some(bundle))
    }
}
