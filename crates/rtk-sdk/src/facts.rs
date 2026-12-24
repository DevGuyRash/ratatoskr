//! Authenticated identity facts and authority-feed heads the endpoint holds (§4.1, §4.3, §5.1,
//! §8.5). These are the endpoint's inputs from services built elsewhere: device-set chains and
//! KT inclusion evidence (served by KT through the broker), committer-admission authorizations
//! (signed by the committing device), and the revocation, burn and KT feed heads. Every input
//! is verified before it is recorded, and no head ever moves backwards.

use std::collections::BTreeSet;

use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
pub use rtk_identity::RecoveryBinding;
use rtk_identity::{
    CommitterAdmission, DeviceSet, IdentityAuthorityKeyCertificate, KtAdmissionEvidence, OrgRoot,
};
use rtk_proto::{
    BurnNotice, DeviceCertificate, FeedHead, KeyPackageRef, KtTreeHead, PrincipalCredential,
    Signed, Statement, Tombstone,
};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, TrustAnchors};
use crate::error::{Result, SdkError};
use crate::store::{Tx, kind, seq_key};

/// One entry of a principal's append-only device-set chain: a signed certificate and the key
/// that signed it (the admitting device or the recovery signer).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainEntry {
    /// The signed certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The admitting key.
    pub signer: VerifyingKey,
}

/// Installer-pinned key-transparency authority and independent witness policy (§7.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtTrust {
    /// C2SP log origin.
    pub origin: String,
    /// Pinned log signing key.
    pub log_key: rtk_kt::TransparencyPublicKey,
    /// Pinned exact-match VRF key.
    pub vrf: rtk_kt::VrfPublicKey,
    /// Required independent witness quorum.
    pub witnesses: rtk_kt::WitnessPolicy,
}

/// Actual KT lookup and cosigned checkpoint, never an asserted inclusion boolean.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtProof {
    /// Signed and witnessed log checkpoint.
    pub checkpoint: rtk_kt::CheckpointNote,
    /// Exact-match authenticated map lookup at that checkpoint.
    pub lookup: rtk_kt::LookupResponse,
}

impl KtProof {
    /// Whether this is the lookup of a principal itself. A handle's (§13.9) is held beside it and
    /// is no evidence of a device.
    pub(crate) fn of_principal(&self) -> bool {
        matches!(
            self.lookup.identifier,
            rtk_kt::LookupIdentifier::Principal(_)
        )
    }

    /// When the pinned witnesses last cosigned this proof, if that is recent enough for any space.
    fn witnessed_at(&self, trust: &KtTrust, now: Timestamp) -> Option<Timestamp> {
        let freshness = rtk_kt::evaluate_freshness(
            &self.checkpoint,
            None,
            &[],
            &trust.witnesses,
            now,
            LONGEST_STALENESS,
            &trust.origin,
            &trust.log_key,
        )
        .ok()?;
        let until = freshness.require_fresh(now).ok()?.expires_at();
        Some(Timestamp::from_millis(
            until
                .as_millis()
                .saturating_sub(LONGEST_STALENESS.as_millis()),
        ))
    }
}

/// A device-set removal in its authenticated position relative to certificate admissions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRemoval {
    /// Number of certificates admitted before this removal.
    pub after_certificates: usize,
    /// Removal signed by an active device of this principal.
    pub removal: Signed<rtk_identity::DeviceSetRemoval>,
    /// The signing device's certified public key.
    pub signer: VerifyingKey,
}

/// An authenticated recovery-verifier rotation in the device-set history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryChange {
    /// Number of certificates already admitted when this change was sequenced.
    pub after_certificates: usize,
    /// Active device signing key.
    pub signer: VerifyingKey,
    /// Recovery-key rotation signed by the previous recovery key.
    pub rotation: Signed<rtk_identity::RecoveryKeyRotation>,
    /// Independent approval by the active device, under DEVICE_SET_RECOVERY_KEY_ROTATION.
    pub device_signature: rtk_crypto::Signature,
}

/// A device-key continuity rotation in its authenticated position relative to certificate
/// admissions (§4.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationRecord {
    /// Number of certificates admitted before this rotation.
    pub after_certificates: usize,
    /// The rotation, signed by the device's previous key.
    pub rotation: rtk_identity::DeviceKeyRotation,
}

/// What the endpoint knows, authenticated, about one principal: its credential, its
/// device-set chain in order (starting with the verified enrollment), and KT inclusion
/// evidence for its devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PrincipalFacts {
    /// The principal credential.
    pub credential: Signed<PrincipalCredential>,
    /// The identity-authority key that issued it, certified by a pinned root.
    pub authority: IdentityAuthorityKeyCertificate,
    /// The device-set chain.
    pub chain: Vec<ChainEntry>,
    /// The principal's recovery signer, when the chain uses it.
    pub recovery_key: Option<VerifyingKey>,
    /// Initial recovery key binding, signed by the first device. A bare public key is never
    /// sufficient to authorize recovery admissions.
    pub recovery_binding: Option<Signed<RecoveryBinding>>,
    /// Subsequent authenticated rotations, retained in order.
    pub recovery_changes: Vec<RecoveryChange>,
    /// KT inclusion evidence per device, from the KT client.
    pub kt: Vec<KtProof>,
    /// Append-only device removal transitions; they cannot disappear in a later snapshot.
    pub removals: Vec<DeviceRemoval>,
    /// Append-only device-key continuity rotations (§4.5). Facts without any keep the shape
    /// stored before rotations existed (`rtk_broker::wire::compat`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rotations: Vec<KeyRotationRecord>,
}

impl<'de> Deserialize<'de> for PrincipalFacts {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use rtk_broker::wire::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            credential: Signed<PrincipalCredential>,
            authority: IdentityAuthorityKeyCertificate,
            chain: Vec<ChainEntry>,
            recovery_key: Option<VerifyingKey>,
            recovery_binding: Option<Signed<RecoveryBinding>>,
            recovery_changes: Vec<RecoveryChange>,
            kt: Vec<KtProof>,
            removals: Vec<DeviceRemoval>,
            #[serde(default)]
            rotations: compat::Newer<Vec<KeyRotationRecord>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(PrincipalFacts {
            credential: fields.credential,
            authority: fields.authority,
            chain: fields.chain,
            recovery_key: fields.recovery_key,
            recovery_binding: fields.recovery_binding,
            recovery_changes: fields.recovery_changes,
            kt: fields.kt,
            removals: fields.removals,
            rotations: fields.rotations.0,
        })
    }
}

impl PrincipalFacts {
    /// The principal.
    pub fn principal(&self) -> PrincipalId {
        self.credential.statement.principal_id
    }

    pub(crate) fn sponsored_admission(&self) -> Option<&Signed<rtk_proto::SponsoredAdmission>> {
        self.sponsoring_lookup()?.lookup.entry.sponsored_admission()
    }

    /// The newest lookup that shows how a device of another principal admitted the first one. The
    /// chain replays only with it, and the log's newest entry no longer has it once that first
    /// device is removed or its key rotated.
    fn sponsoring_lookup(&self) -> Option<&KtProof> {
        let first = self.chain.first()?;
        self.kt
            .iter()
            .filter(|proof| {
                proof.lookup.identifier == rtk_kt::LookupIdentifier::Principal(self.principal())
                    && proof
                        .lookup
                        .entry
                        .devices
                        .contains(&first.certificate.statement)
                    && proof.lookup.entry.sponsored_admission().is_some()
            })
            .max_by_key(|proof| proof.lookup.head.size)
    }

    /// The principal's newest lookup of itself.
    pub(crate) fn newest_lookup(&self) -> Option<&KtProof> {
        self.kt
            .iter()
            .filter(|proof| proof.of_principal())
            .max_by_key(|proof| proof.lookup.head.size)
    }

    /// These facts as a stranger needs them: with the principal's devices as the log shows them
    /// now, and not every older lookup that showed them.
    pub(crate) fn for_stranger(mut self) -> Self {
        let mut kt: Vec<KtProof> = self.newest_lookup().cloned().into_iter().collect();
        if let Some(sponsoring) = self.sponsoring_lookup()
            && !kt.contains(sponsoring)
        {
            kt.push(sponsoring.clone());
        }
        self.kt = kt;
        self
    }

    /// Whether the newest lookup shows every active device but those in `held`. A chain proves its
    /// devices to whoever knows one of them; its first certificate vouches for itself, and a stolen
    /// device can certify another. The log is what the principal itself watches (§7.6).
    pub(crate) fn in_log(
        &self,
        tx: &Tx<'_>,
        held: Option<&Self>,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<bool> {
        let current = |facts: &Self| -> Result<Vec<DeviceCertificate>> {
            let set = facts.device_set_with_trust(tx, now, trust)?;
            Ok(set
                .active_devices()
                .filter_map(|device| set.device(device))
                .map(rtk_identity::Device::current_certificate)
                .collect())
        };
        let known = held.map(current).transpose()?.unwrap_or_default();
        let newest = held
            .into_iter()
            .chain([self])
            .filter_map(Self::newest_lookup)
            .max_by_key(|proof| proof.lookup.head.size);
        Ok(current(self)?.iter().all(|certificate| {
            known.contains(certificate)
                || newest.is_some_and(|proof| proof.lookup.entry.devices.contains(certificate))
        }))
    }

    /// Whether the newest lookup lists `device` as it is now.
    pub(crate) fn lists(
        &self,
        tx: &Tx<'_>,
        device: DeviceId,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<bool> {
        let set = self.device_set_with_trust(tx, now, trust)?;
        Ok(set.device(device).is_some_and(|device| {
            let current = device.current_certificate();
            self.newest_lookup()
                .is_some_and(|proof| proof.lookup.entry.devices.contains(&current))
        }))
    }

    /// Whether the newest lookup stays fresh for half of what admissions allow, and shows every
    /// active device: what a daemon keeps true of its own principal and of whoever it admits.
    pub(crate) fn log_current(
        &self,
        tx: &Tx<'_>,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<bool> {
        let half = rtk_types::defaults::KT_MAX_STALENESS.as_millis() / 2;
        Ok(self
            .newest_lookup()
            .and_then(|proof| proof.witnessed_at(&trust.kt, now))
            .is_some_and(|at| now.saturating_since(at).as_millis() <= half)
            && self.in_log(tx, None, now, trust)?)
    }

    /// What a card adds to what is held of its principal: of two histories, one of which extends
    /// the other, the longer one, with the credential issued last and the lookups of the card. Two
    /// histories that part are left for [`record`] to refuse.
    pub(crate) fn joined(self, held: &Self) -> Self {
        let latest = if self.credential.statement.issued_at > held.credential.statement.issued_at {
            &self
        } else {
            held
        };
        let (credential, authority) = (latest.credential.clone(), latest.authority.clone());
        let longer = if held.chain.starts_with(&self.chain)
            && held.removals.starts_with(&self.removals)
            && held.rotations.starts_with(&self.rotations)
            && held.recovery_changes.starts_with(&self.recovery_changes)
        {
            Self {
                kt: self.kt,
                ..held.clone()
            }
        } else {
            self
        };
        Self {
            credential,
            authority,
            ..longer
        }
    }

    /// Rebuild the authenticated device set, verifying every signature in the chain.
    pub(crate) fn device_set_with_trust(
        &self,
        tx: &Tx<'_>,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<DeviceSet> {
        // What the org's authority signed stays readable after a rotation, with or without a new
        // certificate for its key, and while the root is compromised: only admissions wait then
        // (§18.6).
        let org = self.credential.statement.org;
        let root = crate::trust::root_behind(tx, trust, org, &self.authority);
        self.rebuild_device_set(now, root)
    }
    fn rebuild_device_set(&self, now: Timestamp, root: Result<OrgRoot>) -> Result<DeviceSet> {
        if self.removals.iter().any(|r| {
            r.after_certificates == 0
                || r.after_certificates > self.chain.len()
                || r.removal.statement.removed_at > now
        }) || self
            .removals
            .windows(2)
            .any(|pair| pair[0].after_certificates > pair[1].after_certificates)
        {
            return Err(SdkError::Outcome(Outcome::Malformed));
        }
        let (first, rest) = self
            .chain
            .split_first()
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        match (&self.recovery_key, &self.recovery_binding) {
            (None, None) => {}
            (Some(key), Some(binding))
                if binding.statement.key == *key
                    && binding.statement.principal == self.principal()
                    && binding.statement.bound_at >= first.certificate.statement.issued_at
                    && binding.statement.bound_at <= now =>
            {
                binding.verify(&first.certificate.statement.device_key)?;
            }
            _ => return Err(SdkError::Outcome(Outcome::NotAdmitted)),
        }
        // A set its own first device began needs no org's root.
        let mut set = if matches!(
            first.certificate.statement.admitted_by,
            rtk_proto::Admitter::OrgEnrollment(_)
        ) {
            if first.signer != self.authority.key {
                return Err(Outcome::NotAdmitted.into());
            }
            let root = root?;
            // The key's certificate may have lapsed since. Whether the principal is still who the
            // org said is asked of the credential.
            let authority = root.certified(&self.authority);
            DeviceSet::from_initial_org(
                first.certificate.clone(),
                authority,
                &root,
                now.min(crate::trust::last_valid(authority)),
                self.credential.statement.kind,
                self.recovery_key,
            )?
        } else if let rtk_proto::Admitter::Device(id) = first.certificate.statement.admitted_by
            && id != first.certificate.statement.device
        {
            let root = root?;
            let admission = self
                .sponsored_admission()
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            if admission.statement.signer != first.signer {
                return Err(Outcome::NotAdmitted.into());
            }
            DeviceSet::from_sponsored(
                first.certificate.clone(),
                admission,
                root.certified(&self.authority),
                &root,
                now,
                self.credential.statement.kind,
                self.recovery_key,
            )?
        } else {
            DeviceSet::from_initial(first.certificate.clone(), &first.signer, self.recovery_key)?
        };
        // Each change in its position: a removal (0), a recovery-signer rotation (1) or a
        // device-key rotation (2).
        let mut changes: Vec<_> =
            self.removals
                .iter()
                .enumerate()
                .map(|(i, r)| (r.after_certificates, r.removal.statement.removed_at, 0u8, i))
                .chain(
                    self.recovery_changes.iter().enumerate().map(|(i, r)| {
                        (r.after_certificates, r.rotation.statement.rotated_at, 1, i)
                    }),
                )
                .chain(
                    self.rotations
                        .iter()
                        .enumerate()
                        .map(|(i, r)| (r.after_certificates, r.rotation.rotated_at, 2, i)),
                )
                .collect();
        changes.sort_by_key(|(position, at, _, _)| (*position, *at));
        if changes
            .iter()
            .any(|(position, at, _, _)| *position == 0 || *position > self.chain.len() || *at > now)
            || changes
                .windows(2)
                .any(|pair| pair[0].0 == pair[1].0 && pair[0].1 == pair[1].1)
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        let mut changes = changes.into_iter().peekable();
        for position in 1..=self.chain.len() {
            while changes.peek().is_some_and(|change| change.0 == position) {
                let (_, _, kind, index) = changes
                    .next()
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?;
                if kind == 2 {
                    set.apply_device_key_rotation(self.rotations[index].rotation.clone())?;
                } else if kind == 1 {
                    let rotation = &self.recovery_changes[index];
                    if self.recovery_binding.as_ref().is_some_and(|binding| {
                        rotation.rotation.statement.rotated_at <= binding.statement.bound_at
                    }) {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    set.rotate_recovery_key(
                        rotation.rotation.clone(),
                        rotation.device_signature,
                        &rotation.signer,
                    )?;
                } else {
                    let removal = &self.removals[index];
                    set.remove(removal.removal.clone(), &removal.signer)?;
                }
            }
            if let Some(entry) = rest.get(position - 1) {
                set.admit_certificate(entry.certificate.clone(), &entry.signer, now)?;
            }
        }
        if set.principal() != self.principal() {
            return Err(SdkError::Outcome(Outcome::NotAdmitted));
        }
        Ok(set)
    }

    /// Replay the authenticated history through the time of a sequenced statement (§4.3, §6.5).
    fn device_set_at(
        mut self,
        tx: &Tx<'_>,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<DeviceSet> {
        // A catch-up statement can precede later admissions or removals already recorded here.
        // Replay the prefix through the identity crate, which owns device-set verification.
        self.chain
            .retain(|entry| entry.certificate.statement.issued_at <= now);
        self.removals
            .retain(|entry| entry.removal.statement.removed_at <= now);
        self.recovery_changes
            .retain(|entry| entry.rotation.statement.rotated_at <= now);
        self.rotations
            .retain(|entry| entry.rotation.rotated_at <= now);
        if self
            .recovery_binding
            .as_ref()
            .is_some_and(|binding| binding.statement.bound_at > now)
        {
            self.recovery_binding = None;
            self.recovery_key = None;
        }
        self.device_set_with_trust(tx, now, trust)
    }

    /// Every key this principal's authenticated history ever certified for one of its devices.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &VerifyingKey> {
        self.chain
            .iter()
            .map(|entry| &entry.certificate.statement.device_key)
            .chain(self.rotations.iter().map(|entry| &entry.rotation.new_key))
    }

    /// The handles the newest KT entry held here gives this principal (§13.9).
    pub(crate) fn active_handles(&self) -> impl Iterator<Item = &str> {
        self.kt
            .iter()
            .max_by_key(|proof| proof.lookup.head.size)
            .into_iter()
            .flat_map(|proof| handles_of(&proof.lookup.entry))
    }

    /// The chain entry that certifies `device`.
    pub(crate) fn entry(&self, device: DeviceId) -> Option<&ChainEntry> {
        self.chain
            .iter()
            .rev()
            .find(|entry| entry.certificate.statement.device == device)
    }

    /// The newest KT evidence for `device`, as it stands after its key rotations (§4.5), judged
    /// fresh at `at`.
    pub(crate) fn kt_evidence(
        &self,
        tx: &Tx<'_>,
        device: DeviceId,
        trust: &KtTrust,
        org_trust: &TrustAnchors,
        (now, at): (Timestamp, Timestamp),
        max_age: rtk_types::DurationMs,
    ) -> Result<KtAdmissionEvidence> {
        self.entry(device)
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        let certificate = &self
            .device_set_with_trust(tx, now, org_trust)?
            .device(device)
            .map(rtk_identity::Device::current_certificate)
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        let proof = self
            .kt
            .iter()
            .filter(|p| {
                // Admission rests on the principal's own lookup.
                p.of_principal() && p.lookup.entry.devices.contains(certificate)
            })
            .max_by_key(|p| p.lookup.head.size)
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
        let freshness = rtk_kt::evaluate_freshness(
            &proof.checkpoint,
            None,
            &[],
            &trust.witnesses,
            at,
            max_age,
            &trust.origin,
            &trust.log_key,
        )?;
        rtk_kt::require_inclusion_at_fresh_head(
            &freshness,
            &proof.lookup,
            trust.vrf,
            certificate,
            at,
        )?;
        let head = freshness.require_fresh(at)?;
        Ok(KtAdmissionEvidence {
            device,
            device_key: certificate.device_key,
            head_at: Timestamp::from_millis(
                head.expires_at()
                    .as_millis()
                    .saturating_sub(max_age.as_millis()),
            ),
            // Independence has already been checked using the actual pinned, signed declarations.
            witness_operators: (0..head.counted())
                .map(|index| format!("verified-component-{index}"))
                .collect(),
            host_operator: None,
            identity_authority_operator: None,
        })
    }
}

/// Authority-feed heads from an authoritative source (the broker or the identity authority):
/// the revocation feed (with the revocation identifiers of capability tokens it revoked), the
/// burn feed (with the broker-signed tombstones of its global burns) and the KT head. Each head
/// names when it was authoritative; a decision with a head older than its freshness bound fails
/// closed. Every tombstone's authorization is verified by `rtk-retention` before anything burns.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityFeeds {
    /// The revocation-feed head and when it was current.
    pub revocation_head: Option<(FeedHead, Timestamp)>,
    /// Revocation identifiers of revoked capability tokens.
    pub revoked_tokens: Vec<Vec<u8>>,
    /// The burn-feed head and when it was current.
    pub burn_head: Option<(FeedHead, Timestamp)>,
    /// Tombstones of the global burns up to that head.
    pub tombstones: Vec<Signed<Tombstone>>,
    /// The KT head.
    pub kt_head: Option<KtTreeHead>,
    /// When the authority observed this KT head, covered by the snapshot signature.
    pub kt_at: Option<Timestamp>,
}

impl Statement for AuthorityFeeds {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feeds/2", KeyClass::Broker)
    }
}

/// The endpoint's recorded feed state: its high-water marks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Marks {
    pub revocation: Option<(FeedHead, Timestamp)>,
    pub revoked: BTreeSet<Vec<u8>>,
    pub burn: Option<(FeedHead, Timestamp)>,
    pub kt: Option<KtTreeHead>,
    /// When the KT head was obtained from an authoritative source.
    pub kt_at: Option<Timestamp>,
    /// How many independently operated witnesses cosigned that head, as verified here.
    #[serde(default)]
    pub kt_witnesses: u64,
}

/// The highest sequencer generation seen in a verified annotation of `space`: generations
/// belong to each space's own sequencer, so one space's succession fences nothing elsewhere.
pub(crate) fn sequencer_generation(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<Option<rtk_types::Generation>> {
    tx.get(kind::SEQ_GENERATION, space.as_bytes())
}

pub(crate) fn put_sequencer_generation(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: rtk_types::Generation,
) -> Result<()> {
    tx.put(kind::SEQ_GENERATION, space.as_bytes(), &generation)
}

const MARKS: &[u8] = b"marks";

pub(crate) fn marks(tx: &Tx<'_>) -> Result<Marks> {
    let mut marks: Marks = tx.get(kind::SINGLETON, MARKS)?.unwrap_or_default();
    // A local grant revoke is an authority input immediately. It is also retained in the signed
    // revocation feed when one is available, so every endpoint-side boundary observes the revoke
    // without waiting for a feed round trip.
    for (id, _) in tx.scan::<Timestamp>(kind::GRANT_REVOKED, &[])? {
        marks.revoked.insert(id);
    }
    Ok(marks)
}

pub(crate) fn put_marks(tx: &Tx<'_>, marks: &Marks) -> Result<()> {
    tx.put(kind::SINGLETON, MARKS, marks)
}

pub(crate) fn load(tx: &Tx<'_>, principal: PrincipalId) -> Result<Option<PrincipalFacts>> {
    tx.get(kind::PEER, principal.as_bytes())
}

/// The active handles a KT entry gives its principal (§13.9).
pub(crate) fn handles_of(entry: &rtk_kt::KtEntry) -> impl Iterator<Item = &str> {
    entry
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            rtk_kt::KtAttribute::Handle(binding)
                if binding.principal == entry.principal
                    && binding.status == rtk_kt::HandleStatus::Active =>
            {
                Some(binding.handle.as_str())
            }
            _ => None,
        })
}

/// How many principal lookups the facts of one principal keep (the newest by head).
const PRINCIPAL_LOOKUPS_KEPT: usize = 8;
/// The longest `kt-max-staleness` a space may set (§3.9).
const LONGEST_STALENESS: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);

/// Verify and record `facts`, refusing a chain that does not extend the recorded one.
pub(crate) fn record(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    facts: PrincipalFacts,
) -> Result<()> {
    let credential =
        crate::trust::verify_credential(tx, trust, &facts.credential, &facts.authority, now)?;
    record_verified(tx, trust, now, &credential, facts)
}

/// Record the facts of somebody whose signature on a document of a space's state has to be checked
/// and who left it since. They show whose key it was. Whether the person is still who the org said
/// is no question then, so a credential that has run out counts as it did before that (§4.2).
pub(crate) fn record_signer(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    facts: PrincipalFacts,
) -> Result<()> {
    let credential =
        crate::trust::verify_departed(tx, trust, &facts.credential, &facts.authority, now)?;
    record_verified(tx, trust, now, &credential, facts)
}

fn record_verified(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    credential: &PrincipalCredential,
    mut facts: PrincipalFacts,
) -> Result<()> {
    if facts.kt.len() > 4096
        || facts.chain.len() > 4096
        || facts.removals.len() > 4096
        || facts.rotations.len() > 4096
        || facts.recovery_changes.len() > 4096
    {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    for proof in &facts.kt {
        if proof.checkpoint.head().origin != trust.kt.origin
            || proof.checkpoint.head() != &proof.lookup.head
        {
            return Err(SdkError::Outcome(Outcome::SignatureInvalid));
        }
        proof.checkpoint.verify_log_signature(&trust.kt.log_key)?;
        let entry = rtk_kt::verify_lookup(&proof.lookup, trust.kt.vrf)?;
        if entry.principal != credential.principal_id {
            return Err(SdkError::Outcome(Outcome::NotAdmitted));
        }
    }
    facts.device_set_with_trust(tx, now, trust)?;
    for proof in &facts.kt {
        if let Some((left, right)) =
            crate::verification::kt_conflict(tx, &trust.kt, &proof.checkpoint, now)?
        {
            tx.put(kind::SINGLETON, b"kt-contradiction", &(left, right))?;
            return Err(rtk_kt::KtError::Contradicted.into());
        }
        let known = crate::verification::known_kt_head(tx)?;
        if known
            .as_ref()
            .is_none_or(|old| old.head().size <= proof.checkpoint.head().size)
        {
            crate::verification::keep_note(tx, &proof.checkpoint)?;
        }
    }
    if facts
        .chain
        .iter()
        .any(|entry| entry.certificate.statement.principal != credential.principal_id)
    {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    if let Some(old) = load(tx, credential.principal_id)? {
        let last_change = old
            .removals
            .iter()
            .map(|r| r.removal.statement.removed_at)
            .chain(
                old.recovery_changes
                    .iter()
                    .map(|r| r.rotation.statement.rotated_at),
            )
            .max();
        if facts.removals.iter().skip(old.removals.len()).any(|r| {
            r.after_certificates < old.chain.len()
                || last_change.is_some_and(|at| r.removal.statement.removed_at <= at)
        }) || facts
            .recovery_changes
            .iter()
            .skip(old.recovery_changes.len())
            .any(|r| {
                r.after_certificates < old.chain.len()
                    || last_change.is_some_and(|at| r.rotation.statement.rotated_at <= at)
            })
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        if old.recovery_key != facts.recovery_key
            || old.recovery_binding != facts.recovery_binding
            || !facts.recovery_changes.starts_with(&old.recovery_changes)
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        if !facts.removals.starts_with(&old.removals)
            || !facts.rotations.starts_with(&old.rotations)
        {
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
        if facts.chain.len() < old.chain.len() || facts.chain[..old.chain.len()] != old.chain[..] {
            tracing::warn!(target: "rtk_sdk", "refused a device-set chain that does not extend the recorded one");
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
        for evidence in old.kt {
            if !facts.kt.contains(&evidence) {
                facts.kt.push(evidence);
            }
        }
    }
    // One state of the log shows one entry, so only the proof of it that stays fresh longest is
    // kept: a log nobody writes to is witnessed again and again at the same size.
    let mut kept: Vec<KtProof> = Vec::new();
    for proof in std::mem::take(&mut facts.kt) {
        match kept.iter_mut().find(|held| {
            held.lookup.identifier == proof.lookup.identifier
                && held.lookup.head == proof.lookup.head
        }) {
            Some(held)
                if held.checkpoint == proof.checkpoint
                    || held.witnessed_at(&trust.kt, now) >= proof.witnessed_at(&trust.kt, now) => {}
            Some(held) => *held = proof,
            None => kept.push(proof),
        }
    }
    facts.kt = kept;
    // A principal lookup is evidence at its head, and readers take the newest one that shows
    // what they need. Only the newest are kept, so refreshing a peer's lookup whenever the
    // held one goes stale never fills the record; the one its first device rests on stays.
    let mut heads: Vec<u64> = facts
        .kt
        .iter()
        .filter(|proof| proof.of_principal())
        .map(|proof| proof.lookup.head.size)
        .collect();
    if heads.len() > PRINCIPAL_LOOKUPS_KEPT {
        heads.sort_unstable_by(|a, b| b.cmp(a));
        let oldest_kept = heads[PRINCIPAL_LOOKUPS_KEPT - 1];
        let sponsoring = facts.sponsoring_lookup().cloned();
        facts.kt.retain(|proof| {
            !proof.of_principal()
                || proof.lookup.head.size >= oldest_kept
                || Some(proof) == sponsoring.as_ref()
        });
    }
    if facts.kt.len() > 4096 {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    tx.put(kind::PEER, credential.principal_id.as_bytes(), &facts)
}

/// The certificate check MLS asks applications to run (§4.3 check (a)): the certificate is
/// the recorded, active certificate of its device in its principal's authenticated chain.
pub(crate) fn check_certificate(
    tx: &Tx<'_>,
    now: Timestamp,
    trust: &TrustAnchors,
    cert: &DeviceCertificate,
) -> std::result::Result<(), rtk_mls::Error> {
    let facts = match load(tx, cert.principal) {
        Ok(Some(facts)) => facts,
        Ok(None) => return Err(rtk_mls::Error::Refused(Outcome::PolicyInputStale)),
        // Facts that cannot be read are this endpoint's fault, not input that is stale.
        Err(_) => return Err(rtk_mls::Error::Storage(rtk_mls::KvError::Unavailable)),
    };
    let set = facts
        .clone()
        .device_set_at(tx, now, trust)
        .map_err(|_| rtk_mls::Error::Credential)?;
    // The certificate as it stands after the device's authenticated key rotations (§4.5).
    match set.device(cert.device) {
        Some(device) if device.is_active() && device.current_certificate() == *cert => Ok(()),
        // The device's certificate naming a key it never held here: the rotation that
        // announced the key has not reached this endpoint yet, so the check waits for it.
        Some(device)
            if device.is_active()
                && DeviceCertificate {
                    device_key: cert.device_key,
                    admitted_by: rtk_proto::Admitter::Device(cert.device),
                    ..device.certificate().clone()
                } == *cert
                && cert.device_key != device.certificate().device_key
                && !facts.rotations.iter().any(|record| {
                    record.rotation.device == cert.device
                        && (record.rotation.old_key == cert.device_key
                            || record.rotation.new_key == cert.device_key)
                }) =>
        {
            Err(rtk_mls::Error::Refused(Outcome::PolicyInputStale))
        }
        _ => Err(rtk_mls::Error::Credential),
    }
}

/// The verifying key of a device active at `now`, from the authenticated history (§4.3, §6.5).
pub(crate) fn device_key(
    tx: &Tx<'_>,
    now: Timestamp,
    trust: &TrustAnchors,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<VerifyingKey> {
    let facts = load(tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let set = facts.device_set_at(tx, now, trust)?;
    set.device(device)
        .filter(|device| device.is_active())
        .map(|device| device.current_key())
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}

/// Whether `device` is an active device of `principal` now, as far as this endpoint knows (§4.7): a
/// question about what an action may rely on here, never about the state members agree on.
pub(crate) fn is_active(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<bool> {
    let key = device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, device);
    Ok(crate::receive::verdict(key)?.is_ok())
}

/// The principal a device belongs to, from the recorded chains: `Ok(None)` for a device no
/// recorded chain certifies. An `Err` is this endpoint's own storage failing to be read, which
/// says nothing about the device, and is never "not certified".
pub(crate) fn principal_of(tx: &Tx<'_>, device: DeviceId) -> Result<Option<PrincipalId>> {
    if let Some(principal) = tx.get::<PrincipalId>(kind::DEVICE_PRINCIPAL, device.as_bytes())? {
        let facts: PrincipalFacts =
            tx.require(kind::PEER, principal.as_bytes(), "device principal")?;
        if facts.principal() != principal
            || facts
                .entry(device)
                .is_none_or(|e| e.certificate.statement.principal != principal)
        {
            return Err(crate::store::corrupt("device principal"));
        }
        return Ok(Some(principal));
    }
    // Rebuild from the same ordered records as a cold lookup. Preserve the first
    // principal in key order if historical chains mention the same device.
    let mut owners = std::collections::BTreeMap::new();
    for (key, facts) in tx.scan::<PrincipalFacts>(kind::PEER, &[])? {
        for entry in &facts.chain {
            let certificate = &entry.certificate.statement;
            if key != certificate.principal.as_bytes() || facts.principal() != certificate.principal
            {
                return Err(crate::store::corrupt("device principal"));
            }
            owners
                .entry(certificate.device)
                .or_insert(certificate.principal);
        }
    }
    if !owners.contains_key(&device) {
        return Ok(None);
    }
    for (id, principal) in &owners {
        tx.put(kind::DEVICE_PRINCIPAL, id.as_bytes(), principal)?;
    }
    Ok(owners.get(&device).copied())
}

fn admission_prefix(
    space: SpaceId,
    candidate: PrincipalId,
    committer: DeviceId,
    package: KeyPackageRef,
) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(candidate.as_bytes());
    key.extend_from_slice(committer.as_bytes());
    key.extend_from_slice(&package.0);
    key
}

pub(crate) fn record_committer_admission(
    ctx: &Ctx<'_>,
    admission: Signed<CommitterAdmission>,
) -> Result<()> {
    let claim = &admission.statement;
    let key = device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        claim.committer_principal,
        claim.committer,
    )?;
    let statement = admission.verify(&key)?;
    let mut key = admission_prefix(
        statement.space,
        statement.candidate_principal,
        statement.committer,
        statement.key_package_ref,
    );
    key.extend_from_slice(&statement.policy_generation.to_be_bytes());
    ctx.tx.put(kind::ADMISSION, &key, &admission)
}

/// The committer's latest claim to admit `candidate` with `package`, among those made under a policy
/// no newer than `generation`. A change sequenced between the claim and its commit voids no claim:
/// whether the committer may still admit is asked of the policy itself.
pub(crate) fn committer_admission(
    tx: &Tx<'_>,
    space: SpaceId,
    candidate: PrincipalId,
    committer: DeviceId,
    package: KeyPackageRef,
    generation: Generation,
) -> Result<Option<Signed<CommitterAdmission>>> {
    let claims = admission_prefix(space, candidate, committer, package);
    let admission = tx
        .scan::<Signed<CommitterAdmission>>(kind::ADMISSION, &claims)?
        .into_iter()
        .map(|(_, admission)| admission)
        .rfind(|admission| admission.statement.policy_generation <= generation.0);
    if let Some(admission) = &admission {
        let facts = load(tx, admission.statement.committer_principal)?
            .ok_or_else(|| crate::store::corrupt("committer admission signer"))?;
        // It was checked against the committer's key when it was recorded; the committer may have
        // rotated its key before that (§4.5) or since.
        if !facts.keys().any(|key| admission.verify(key).is_ok()) {
            return Err(crate::store::corrupt("committer admission"));
        }
    }
    Ok(admission)
}

/// A head may advance or stay; a lower position is a rollback and the same position with
/// another hash is a fork. Both are refused.
fn advance(old: Option<(FeedHead, Timestamp)>, new: (FeedHead, Timestamp)) -> Result<()> {
    if let Some((old, at)) = old {
        if new.0.position < old.position || new.1 < at {
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
        if new.0.position == old.position && new.0.hash != old.hash {
            tracing::warn!(target: "rtk_sdk", "authority feed head forked; refused");
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
    }
    Ok(())
}

pub(crate) fn apply_feeds(ctx: &Ctx<'_>, signed: Signed<AuthorityFeeds>) -> Result<()> {
    apply_heads(ctx, signed, advance)
}

/// The feeds of a snapshot whose scopes were each compared with what this endpoint applied of them
/// (`secret_gate`). Their one head covers the spaces the endpoint is in now, so it says nothing
/// against a head over others; only its time may not go back.
pub(crate) fn apply_scoped_feeds(ctx: &Ctx<'_>, signed: Signed<AuthorityFeeds>) -> Result<()> {
    apply_heads(ctx, signed, |old, new| {
        if old.is_some_and(|(_, at)| new.1 < at) {
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
        Ok(())
    })
}

fn apply_heads(
    ctx: &Ctx<'_>,
    signed: Signed<AuthorityFeeds>,
    advance: impl Fn(Option<(FeedHead, Timestamp)>, (FeedHead, Timestamp)) -> Result<()>,
) -> Result<()> {
    let feeds = signed.verify(&ctx.inner.trust.broker)?.clone();
    if feeds.revocation_head.is_some_and(|(_, at)| at > ctx.now)
        || feeds.burn_head.is_some_and(|(_, at)| at > ctx.now)
        || feeds.kt_at.is_some_and(|at| at > ctx.now)
        || feeds.kt_at.is_some() != feeds.kt_head.is_some()
    {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    let mut marks = marks(ctx.tx)?;
    let (mut revocation_private, mut burn_private): (bool, bool) = ctx
        .tx
        .get(kind::SINGLETON, b"private-authority-heads-v2")?
        .unwrap_or_default();
    // Version 2 blinds private journal digests. Rebind each hash namespace once, while
    // retaining the existing position and timestamp checks for old endpoint stores (§8.5).
    let check_head =
        |old: Option<(FeedHead, Timestamp)>, new: (FeedHead, Timestamp), private: bool| {
            let old = old.map(|(mut head, at)| {
                if !private {
                    head.hash = new.0.hash;
                }
                (head, at)
            });
            advance(old, new)
        };
    if let Some(head) = feeds.revocation_head {
        check_head(marks.revocation, head, revocation_private)?;
        marks.revocation = Some(head);
        revocation_private = true;
    } else if !feeds.revoked_tokens.is_empty() {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    marks.revoked.extend(feeds.revoked_tokens);
    if let Some(head) = feeds.burn_head {
        check_head(marks.burn, head, burn_private)?;
        marks.burn = Some(head);
        burn_private = true;
    } else if !feeds.tombstones.is_empty() {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    if let Some(kt) = feeds.kt_head {
        if let Some(old) = marks.kt
            && (kt.tree_size < old.tree_size
                || (kt.tree_size == old.tree_size && kt.root_hash != old.root_hash))
        {
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
        marks.kt = Some(kt);
        // A replay proves only the original observation; receiving it again adds no freshness.
        if marks.kt_at > feeds.kt_at {
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
        marks.kt_at = feeds.kt_at;
        marks.kt_witnesses = 0;
    }
    put_marks(ctx.tx, &marks)?;
    for tombstone in feeds.tombstones {
        if let Some(notice) = verify_tombstone(ctx, &tombstone)? {
            ctx.tx.put(
                "burn-tombstone",
                &seq_key(notice.space, notice.seq),
                &tombstone,
            )?;
            crate::receive::apply_burn_notice(ctx, &notice)?;
            ctx.tx
                .put(kind::BURN, &seq_key(notice.space, notice.seq), &notice)?;
        }
    }
    ctx.tx.put(
        kind::SINGLETON,
        b"private-authority-heads-v2",
        &(revocation_private, burn_private),
    )?;
    Ok(())
}

/// The stale-authority gate (§5.1, §23.3): while any of this endpoint's high-water marks is
/// stale or missing, or a restored endpoint has not resynchronized, it may read, draft and queue
/// sends, but it starts no E2 or E3 effect, uses no secret, admits no device, declassifies
/// nothing and acts on no loosening. Every such action calls this first; the refusal is
/// `policy-input-stale`.
pub(crate) fn require_fresh_authority(tx: &Tx<'_>, now: Timestamp) -> Result<()> {
    fresh_authority_marks(tx, now).map(drop)
}

pub(crate) fn fresh_authority_marks(tx: &Tx<'_>, now: Timestamp) -> Result<Marks> {
    // An authenticated log fork is sticky evidence, not an ordinary stale/offline condition.
    // Every effect/secret boundary using this common gate stops with the affected spaces.
    if tx.exists(kind::SINGLETON, b"kt-contradiction")? {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let marks = marks(tx)?;
    let fresh = |at: Option<Timestamp>, bound: rtk_types::DurationMs| {
        at.is_some_and(|at| at <= now && now.saturating_since(at) <= bound)
    };
    let fresh = fresh(
        marks.revocation.map(|(_, at)| at),
        rtk_types::defaults::REVOCATION_FEED_FRESHNESS,
    ) && fresh(
        marks.burn.map(|(_, at)| at),
        rtk_types::defaults::BURN_SYNC_MAX_STALENESS,
    ) && fresh(marks.kt_at, rtk_types::defaults::KT_MAX_STALENESS);
    if !fresh || crate::rejoin::rejoin_state(tx)?.resync_pending {
        tracing::info!(target: "rtk_sdk", "refused an effect-starting action under stale authority");
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    Ok(marks)
}

/// Verify a broker-signed tombstone's authorization (§8.6) against the target's broker
/// annotation and signed header: the held copy's when this endpoint holds it, otherwise the
/// annotation the feed carried. The target's author, and holders of `burn` in the space, may
/// burn it; the space's envelope bounds when. `Ok(None)` supplies no deletion authority:
/// the space is absent or the policy predates this endpoint's retained history.
pub(crate) fn verify_tombstone_with(
    ctx: &Ctx<'_>,
    tombstone: &Signed<Tombstone>,
    annotation: Option<&rtk_proto::SignedAnnotation>,
) -> Result<Option<rtk_retention::integrity::VerifiedTombstone>> {
    let statement = tombstone.verify(&ctx.inner.trust.broker)?;
    let space = statement.signed_header.statement.space;
    let Some(record) = crate::space::find(ctx.tx, space)? else {
        return Ok(None);
    };
    let held = crate::receive::message(ctx.tx, space, statement.seq)?
        .filter(|held| held.header == statement.signed_header);
    let annotation = match (&held, annotation) {
        (Some(held), _) => held.annotation.clone(),
        (None, Some(annotation)) => annotation.clone(),
        (None, None) => {
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
    };
    let author = match &held {
        Some(held) => Some(held.sender),
        None => principal_of(ctx.tx, statement.signed_header.statement.sender_device)?,
    };
    // Explicit/time authorizations do not carry a policy generation. Keep only a reference
    // to the authenticated history used at first verification; later holds cannot invalidate
    // an already committed burn (PRD §8.3, §8.6).
    let proof_digest = generation_key(tombstone)?;
    let verified_generation: Option<rtk_types::Generation> =
        ctx.tx.get("burn-policy-generation", &proof_digest)?;
    let mut roster = if verified_generation.is_some() {
        historical_burn_roster(ctx.tx, statement)?
    } else {
        let mut roster = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
        if held.is_some()
            && !roster.contains_key(&statement.signed_header.statement.sender_device)
            && matches!(
                statement.burn_authorization,
                rtk_proto::BurnAuthorization::Ceiling { .. }
                    | rtk_proto::BurnAuthorization::TimeBased { .. }
            )
        {
            // The held header was authenticated before retirement. Automatic expiry needs
            // its historical signature, not a currently active sender (PRD §8.5–§8.6).
            roster.extend(historical_burn_roster(ctx.tx, statement)?);
        }
        roster
    };
    let mut envelope = match statement.burn_authorization {
        rtk_proto::BurnAuthorization::Ceiling { policy_generation } => {
            let sent = statement.signed_header.statement.policy_generation;
            if policy_generation.max(sent) > crate::space::header_generation(ctx.tx, &record)? {
                return Err(rtk_retention::Error::Unverifiable(
                    "future ceiling policy is unavailable",
                )
                .into());
            }
            // Upgrade/join prehistory cannot be reconstructed from the notice. Keep it as
            // metadata without deleting content or stalling native catch-up.
            let (Some(sealed), Some(sealed_at_send)) = (
                crate::space::sealed_generation(ctx.tx, space, policy_generation)?,
                crate::space::sealed_generation(ctx.tx, space, sent)?,
            ) else {
                return Ok(None);
            };
            // The number may be older than the header's when only rights changed in between, but
            // not the envelope: that one was replaced before the message was sent.
            if sealed < sealed_at_send {
                return Err(
                    rtk_retention::Error::Contradicted("ceiling policy was not in force").into(),
                );
            }
            let envelope = if sealed == record.policy.generation {
                record.policy.envelope()?
            } else {
                match crate::space::retention_envelope(ctx.tx, space, sealed)? {
                    Some(envelope) => envelope,
                    None => return Ok(None),
                }
            };
            rtk_retention::policy::Envelope {
                generation: policy_generation,
                ..envelope
            }
        }
        _ => match verified_generation {
            Some(generation) if generation != record.policy.generation => {
                crate::space::retention_envelope(ctx.tx, space, generation)?.ok_or(
                    rtk_retention::Error::Unverifiable(
                        "verified burn policy history is unavailable",
                    ),
                )?
            }
            _ => record.policy.envelope()?,
        },
    };
    envelope.retention = rtk_retention::policy::live_retention(
        envelope.retention,
        statement.signed_header.statement.retention_class,
    )?;
    let mut burners: BTreeSet<PrincipalId> = author.into_iter().collect();
    burners.extend(burners_at(&record.policy, statement));
    // Whoever held the right where the log has the burn, when it could not be judged there yet.
    if let Some(held) = ctx
        .tx
        .get::<BTreeSet<PrincipalId>>(BURNERS, &proof_digest)?
    {
        burners.extend(held);
    }
    if verified_generation.is_some()
        && let rtk_proto::BurnAuthorization::Explicit(request) = &statement.burn_authorization
        && let Some(requester) = roster.get(&request.statement.requester)
    {
        // The exact proof was already authorized, before any later rights withdrawal.
        burners.insert(requester.principal);
    }
    if let rtk_proto::BurnAuthorization::Explicit(request) = &statement.burn_authorization
        && !roster.contains_key(&request.statement.requester)
        && let Some((principal, key)) = device_at(ctx, request.statement.requester, statement.time)?
    {
        // Removed since. It burned while it was one of its principal's devices.
        roster.insert(
            request.statement.requester,
            rtk_retention::integrity::DeviceAuthority { principal, key },
        );
    }
    if let rtk_proto::BurnAuthorization::Explicit(request) = &statement.burn_authorization
        && let Some(requester) = roster.get_mut(&request.statement.requester)
        && request.verify(&requester.key).is_err()
        && let Some(key) = replaced_key(ctx.tx, requester.principal, request, statement.time)?
    {
        requester.key = key;
    }
    let closure = match statement.burn_authorization {
        rtk_proto::BurnAuthorization::SpaceClose { .. } => Some(
            // The statement precedes the burn in the log. Until this endpoint has it, the burn
            // waits. Once the log has passed the burn without one that counts, nothing authorizes
            // it (§8.6).
            match crate::space_close::load(ctx.tx, space)? {
                Some(closure) => closure,
                None => {
                    return Err(missing(
                        ctx,
                        space,
                        statement.time,
                        "space close statement",
                    )?);
                }
            },
        ),
        _ => None,
    };
    let acknowledged = match statement.burn_authorization {
        rtk_proto::BurnAuthorization::AcknowledgmentBased { .. } => Some(
            // The evidence precedes the burn in the log, and counts once it is checked.
            match crate::acknowledgment::load(ctx.tx, statement.message_ref()?)? {
                Some(acknowledged) => acknowledged,
                None if crate::acknowledgment::waits(ctx.tx, statement.message_ref()?)? => {
                    return Err(
                        rtk_retention::Error::Unverifiable("unchecked acknowledgments").into(),
                    );
                }
                None => return Err(missing(ctx, space, statement.time, "acknowledgments")?),
            },
        ),
        _ => None,
    };
    for (device, principal, key) in acknowledged.iter().flat_map(|a| &a.issuers) {
        roster.insert(
            *device,
            rtk_retention::integrity::DeviceAuthority {
                principal: *principal,
                key: *key,
            },
        );
    }
    let request_closure = match (&statement.burn_authorization, &held) {
        (rtk_proto::BurnAuthorization::RequestClose { .. }, Some(held)) => {
            match crate::request_close::closure(ctx.tx, held, statement)? {
                Some(closure) => Some(closure),
                // This endpoint's own record of the request decides (§6.5).
                None => return Ok(None),
            }
        }
        _ => None,
    };
    let statements: Vec<_> = closure
        .iter()
        .map(|closure| (&closure.header, &closure.annotation, closure.closer))
        .chain(
            request_closure
                .iter()
                .flat_map(|(_, statements)| statements)
                .map(|statement| (&statement.header, &statement.annotation, statement.sender)),
        )
        .collect();
    for (header, _, principal) in &statements {
        let device = header.statement.sender_device;
        if roster
            .get(&device)
            .is_some_and(|known| header.verify(&known.key).is_ok())
        {
            continue;
        }
        match historical_key(ctx.tx, device, header)? {
            Some(key) if !roster.contains_key(&device) => {
                roster.insert(
                    device,
                    rtk_retention::integrity::DeviceAuthority {
                        principal: *principal,
                        key,
                    },
                );
            }
            // One device signed the message and the statement under different keys. This endpoint
            // applied the statement itself, and burns by it.
            _ => return Ok(None),
        }
    }
    let state_messages: Vec<_> = statements
        .iter()
        .map(
            |(header, annotation, _)| rtk_retention::integrity::SequencedHeader {
                header,
                annotation,
            },
        )
        .collect();
    let context = rtk_retention::integrity::BurnVerification {
        broker_key: &ctx.inner.trust.broker,
        devices: &roster,
        annotation: &annotation,
        envelope: &envelope,
        applied_generation: crate::space::header_generation(ctx.tx, &record)?,
        effective_burn: &statement.signed_header.statement.burn_class,
        // Checked against the recipients this endpoint knows before it was kept.
        recipient_endpoints: &acknowledged
            .iter()
            .flat_map(|a| a.issuers.iter().map(|(device, ..)| *device))
            .collect(),
        receipts: acknowledged.as_ref().map_or(&[], |a| &a.receipts),
        authorized_burners: &burners,
        own_copy_principal: None,
        secret_body: None,
        request_closure: request_closure.as_ref().map(|(closure, _)| closure),
        state_messages: &state_messages,
        authorized_space_close: closure.as_ref().map(crate::space_close::Closure::statement),
    };
    // The header of a message this endpoint took was authenticated then, with the key its sender
    // had. The sender may have replaced that key since (§4.5).
    let authenticated = held
        .as_ref()
        .is_some_and(|held| !matches!(held.status, crate::receive::MessageStatus::Denied(_)));
    let verified = if authenticated {
        rtk_retention::integrity::verify_authenticated_tombstone(tombstone, &context)?
    } else {
        rtk_retention::integrity::verify_tombstone(tombstone, &context)?
    };
    ctx.tx.put(
        "burn-policy-generation",
        &proof_digest,
        &envelope.generation,
    )?;
    Ok(Some(verified))
}

/// Who held the right to burn a message where the log has a burn of it that had to wait.
const BURNERS: &str = "burn-burners";

/// Who besides its author could burn the message of `tombstone` by `policy` when it was decided,
/// whenever this endpoint learns of it.
fn burners_at(policy: &crate::SpacePolicy, tombstone: &Tombstone) -> BTreeSet<PrincipalId> {
    let header = &tombstone.signed_header.statement;
    policy
        .rights
        .keys()
        .filter(|principal| {
            crate::reporting::burns_as_reader(policy, header, **principal, tombstone.time)
        })
        .copied()
        .collect()
}

/// A burn that cannot be judged at its own position in the log is judged later, when who asked for
/// it may have lost the right since. Keep who holds it here: that is what decides (PRD §8.6).
pub(crate) fn keep_burners(ctx: &Ctx<'_>, tombstone: &Signed<Tombstone>) -> Result<()> {
    let key = generation_key(tombstone)?;
    if ctx.tx.exists(BURNERS, &key)? {
        return Ok(());
    }
    let space = tombstone.statement.signed_header.statement.space;
    let policy = crate::space::load(ctx.tx, space)?.policy;
    ctx.tx
        .put(BURNERS, &key, &burners_at(&policy, &tombstone.statement))
}

/// The key `device` signed `signed` with, among those its certificates and rotations ever named (§4.5).
pub(crate) fn historical_key<T: rtk_proto::Statement + Serialize>(
    tx: &Tx<'_>,
    device: DeviceId,
    signed: &Signed<T>,
) -> Result<Option<rtk_crypto::VerifyingKey>> {
    for (_, facts) in tx.scan::<PrincipalFacts>(kind::PEER, &[])? {
        for entry in &facts.chain {
            let certificate = &entry.certificate.statement;
            if certificate.device == device && signed.verify(&certificate.device_key).is_ok() {
                return Ok(Some(certificate.device_key));
            }
        }
        for record in &facts.rotations {
            if record.rotation.device == device && signed.verify(&record.rotation.new_key).is_ok() {
                return Ok(Some(record.rotation.new_key));
            }
        }
    }
    Ok(None)
}

/// What the log had to bring before a burn decided at `decided` and has not: it may still come, or
/// the log is past it and it never will.
fn missing(
    ctx: &Ctx<'_>,
    space: SpaceId,
    decided: Timestamp,
    what: &'static str,
) -> Result<SdkError> {
    Ok(if crate::burn_sync::passed(ctx, space, decided)? {
        rtk_retention::Error::Contradicted(what)
    } else {
        rtk_retention::Error::Unverifiable(what)
    }
    .into())
}

/// How long a burn request signed before a key rotation may take to be decided.
const REPLACED_KEY_GRACE: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(5);

/// The principal and key of `device` as they were at `at`, if it was active then.
fn device_at(
    ctx: &Ctx<'_>,
    device: DeviceId,
    at: Timestamp,
) -> Result<Option<(PrincipalId, VerifyingKey)>> {
    let Some(principal) = principal_of(ctx.tx, device)? else {
        return Ok(None);
    };
    let Some(facts) = load(ctx.tx, principal)? else {
        return Ok(None);
    };
    let set = facts.device_set_at(ctx.tx, at, &ctx.inner.trust);
    let Ok(set) = crate::receive::verdict(set)? else {
        return Ok(None);
    };
    Ok(set
        .active_devices()
        .any(|active| active == device)
        .then(|| {
            set.device(device)
                .map(|entry| (principal, entry.current_key()))
        })
        .flatten())
}

/// The key that `request` verifies with among those its device replaced after it signed it (§4.5).
fn replaced_key(
    tx: &Tx<'_>,
    principal: PrincipalId,
    request: &Signed<rtk_proto::BurnRequest>,
    at: Timestamp,
) -> Result<Option<VerifyingKey>> {
    let Some(facts) = load(tx, principal)? else {
        return Ok(None);
    };
    Ok(facts
        .rotations
        .iter()
        .map(|record| &record.rotation)
        .find(|rotation| {
            rotation.device == request.statement.requester
                && request.statement.requested_at <= rotation.rotated_at
                // The burn, too, was decided about then: the old key burns nothing later.
                && at <= rotation.rotated_at.saturating_add(REPLACED_KEY_GRACE)
                && request.verify(&rotation.old_key).is_ok()
        })
        .map(|rotation| rotation.old_key))
}

/// Resolve authenticated historical keys for an already verified proof or the held header
/// of an automatic expiry (PRD §8.6). New explicit proofs still need active devices.
fn historical_burn_roster(
    tx: &Tx<'_>,
    tombstone: &Tombstone,
) -> Result<rtk_retention::integrity::DeviceRoster> {
    let sender = tombstone.signed_header.statement.sender_device;
    let request = match &tombstone.burn_authorization {
        rtk_proto::BurnAuthorization::Explicit(request) => Some(request),
        _ => None,
    };
    let mut needed = BTreeSet::from([sender]);
    if let Some(request) = request {
        needed.insert(request.statement.requester);
    }
    let mut roster = rtk_retention::integrity::DeviceRoster::new();
    for (_, facts) in tx.scan::<PrincipalFacts>(kind::PEER, &[])? {
        for device in &needed {
            if facts.entry(*device).is_none() {
                continue;
            }
            // The key it held when it signed, which it may have replaced since (§4.5).
            let signed = |key: &VerifyingKey| match request {
                Some(request) if request.statement.requester == *device => {
                    request.verify(key).is_ok()
                }
                _ => tombstone.signed_header.verify(key).is_ok(),
            };
            let certified = facts
                .chain
                .iter()
                .map(|entry| &entry.certificate.statement)
                .filter(|certificate| certificate.device == *device)
                .map(|certificate| certificate.device_key);
            let rotated = facts
                .rotations
                .iter()
                .map(|record| &record.rotation)
                .filter(|rotation| rotation.device == *device)
                .map(|rotation| rotation.new_key);
            if let Some(key) = certified.chain(rotated).find(signed) {
                roster.insert(
                    *device,
                    rtk_retention::integrity::DeviceAuthority {
                        principal: facts.principal(),
                        key,
                    },
                );
            }
        }
    }
    if roster.len() != needed.len() {
        return Err(
            rtk_retention::Error::Unverifiable("historical burn signer unavailable").into(),
        );
    }
    Ok(roster)
}

/// Exact proof identity in the trusted endpoint store preserves a committed burn (PRD §8.6).
pub(crate) fn has_verified_tombstone(tx: &Tx<'_>, tombstone: &Signed<Tombstone>) -> Result<bool> {
    let statement = &tombstone.statement;
    let (space, seq) = (statement.signed_header.statement.space, statement.seq);
    let stored: Option<Signed<Tombstone>> = tx.get("burn-tombstone", &seq_key(space, seq))?;
    if stored.as_ref() != Some(tombstone) {
        return Ok(false);
    }
    // A proof stored while nothing was held to verify it against settles nothing about a message
    // that came since.
    Ok(match crate::receive::message(tx, space, seq)? {
        Some(held) if held.status != crate::receive::MessageStatus::Burned => {
            proven(tx, statement.message_ref()?)?
        }
        _ => true,
    })
}

fn verify_tombstone(ctx: &Ctx<'_>, tombstone: &Signed<Tombstone>) -> Result<Option<BurnNotice>> {
    let statement = &tombstone.statement;
    // A native authority refresh follows full ordered replay. Reuse the already verified
    // proof, including for a target outside the audience or a compacted historical range.
    if has_verified_tombstone(ctx.tx, tombstone)? {
        return Ok(Some(statement.notice()?));
    }
    let held = crate::receive::message(
        ctx.tx,
        statement.signed_header.statement.space,
        statement.seq,
    )?;
    if held.is_none() {
        // A burn of a message never held here is recorded once its broker signature verifies,
        // so a reply quoting it renders `target-burned`.
        tombstone.verify(&ctx.inner.trust.broker)?;
        if crate::space::find(ctx.tx, statement.signed_header.statement.space)?.is_none() {
            return Ok(None);
        }
        return Ok(Some(statement.notice()?));
    }
    let Some(verified) = verify_tombstone_with(ctx, tombstone, None)? else {
        return Ok(None);
    };
    if verified.scope() != rtk_retention::policy::BurnScope::Global {
        return Ok(None);
    }
    Ok(Some(verified.notice()?))
}

/// One entry of a space's burn feed as the broker serves it (§8.5): the authority-journal
/// entry, and for a global burn its broker-signed tombstone with the target's broker
/// annotation (an endpoint that never held the target learns of the burn from these).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnFeedEntry {
    /// The space-scope authority-journal entry.
    pub entry: rtk_proto::JournalEntry,
    /// The tombstone of a burn entry.
    pub tombstone: Option<Signed<Tombstone>>,
    /// The burned message's broker annotation.
    pub annotation: Option<rtk_proto::SignedAnnotation>,
}

/// Apply a space's burn feed from this endpoint's cursor, in order, then the broker-signed head
/// that confirms it complete (§8.5): every global burn deletes the local copy, its plaintext,
/// keys, flags and excerpts; only a confirmed, fresh head lets quoted excerpts render (§6.7).
/// A gap or fork in the feed is a contradiction (§7.7).
pub(crate) fn apply_burn_feed(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    entries: &[BurnFeedEntry],
    head: &Signed<rtk_retention::feed::BurnFeedHead>,
) -> Result<()> {
    crate::space::load(ctx.tx, space)?;
    let mut feed: rtk_retention::feed::BurnFeed = ctx
        .tx
        .get(kind::BURN_FEED, space.as_bytes())?
        .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(space));
    for item in entries {
        let verified = match &item.tombstone {
            Some(tombstone)
                if crate::receive::message(ctx.tx, space, tombstone.statement.seq)?.is_some() =>
            {
                if has_verified_tombstone(ctx.tx, tombstone)? {
                    // A trusted proof already committed its erasure, but can stand only
                    // for its own canonical burn notice (PRD §8.6).
                    let event = rtk_proto::AuthorityEvent::Burn(tombstone.statement.notice()?);
                    if item.entry.body() != rtk_codec::to_vec(&event)? {
                        return Err(rtk_retention::Error::Contradicted(
                            "burn notice/tombstone mismatch",
                        )
                        .into());
                    }
                    None
                } else {
                    verify_tombstone_with(ctx, tombstone, item.annotation.as_ref())?
                }
            }
            _ => None,
        };
        if let Some(effects) = feed.apply(&item.entry, verified.as_ref(), true)? {
            let target = effects.target;
            if let Some(verified) = &verified {
                let notice = verified.notice()?;
                ctx.tx.put(
                    "burn-tombstone",
                    &seq_key(target.space, target.seq),
                    verified.record(),
                )?;
                crate::receive::apply_burn_notice(ctx, &notice)?;
                ctx.tx
                    .put(kind::BURN, &seq_key(target.space, target.seq), &notice)?;
            }
        } else if let rtk_proto::AuthorityEvent::Burn(notice) =
            rtk_codec::from_slice(item.entry.body())?
        {
            record_burn_notice_only(ctx, &notice)?;
        }
    }
    feed.finish_sync(head, &ctx.inner.trust.broker, ctx.now)?;
    ctx.tx.put(kind::BURN_FEED, space.as_bytes(), &feed)
}

/// After a restart every space's burn feed needs a newly verified head before it gates
/// anything again (rtk-retention's resume rule).
pub(crate) fn resume_burn_feeds(tx: &Tx<'_>) -> Result<()> {
    tx.delete_prefix("checked-burn-inputs", &[])?;
    let feeds: Vec<(Vec<u8>, rtk_retention::feed::BurnFeed)> = tx.scan(kind::BURN_FEED, &[])?;
    for (key, feed) in feeds {
        tx.put(
            kind::BURN_FEED,
            &key,
            &rtk_retention::feed::BurnFeed::resume(feed)?,
        )?;
    }
    Ok(())
}

/// The one answer to "is this message burned?": the global burn notice that counts for it here.
///
/// For a message this endpoint has a record of, a notice counts only once its proof was verified
/// ([`proven`]): the broker's word alone neither hides a message it withheld nor erases one it
/// delivered (§8.6). For one it has no record of there is nothing to hide or erase, and the
/// notice alone keeps quotes and copies of it from showing (§6.7).
pub(crate) fn burn_notice(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<Option<BurnNotice>> {
    let Some(notice) = tx.get::<BurnNotice>(kind::BURN, &seq_key(space, seq))? else {
        return Ok(None);
    };
    let counts = match crate::receive::message(tx, space, seq)? {
        None => true,
        Some(held) => {
            held.status == crate::receive::MessageStatus::Burned
                || (held.reference().header_digest == notice.header_digest
                    && proven(tx, held.reference())?)
        }
    };
    Ok(counts.then_some(notice))
}

/// Whether this endpoint verified a tombstone of exactly `message`. The policy generation it was
/// verified under is recorded with the verification and by nothing else.
pub(crate) fn proven(tx: &Tx<'_>, message: rtk_types::MessageRef) -> Result<bool> {
    let Some(tombstone) =
        tx.get::<Signed<Tombstone>>("burn-tombstone", &seq_key(message.space, message.seq))?
    else {
        return Ok(false);
    };
    Ok(tombstone.statement.message_ref()? == message
        && tx.exists("burn-policy-generation", &generation_key(&tombstone)?)?)
}

fn generation_key(tombstone: &Signed<Tombstone>) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.burn-policy-generation",
        tombstone,
    )?)
}

/// Forget that `tombstone` was verified here: the state it was judged by was not yet the one it was
/// decided under, and what a first verification settled would answer the next.
pub(crate) fn forget_verification(tx: &Tx<'_>, tombstone: &Signed<Tombstone>) -> Result<()> {
    tx.delete("burn-policy-generation", &generation_key(tombstone)?)
}

/// Whether no copy of a message may show or travel: it burned, or a burn that arrived ahead of the
/// log hides it until the log gets there.
pub(crate) fn withdrawn(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<bool> {
    Ok(burn_notice(ctx.tx, space, seq)?.is_some() || crate::burn_sync::hidden(ctx, space, seq)?)
}

/// Keep an authenticated notice without using it as deletion authority (PRD §8.5–§8.6).
/// An endpoint that never held the target still removes excerpts and records its tombstone view.
pub(crate) fn record_burn_notice_only(ctx: &mut Ctx<'_>, notice: &BurnNotice) -> Result<()> {
    let key = seq_key(notice.space, notice.seq);
    if crate::receive::message(ctx.tx, notice.space, notice.seq)?.is_none() {
        crate::receive::apply_burn_notice(ctx, notice)?;
        ctx.tx.put(kind::BURN, &key, notice)?;
    }
    Ok(())
}
