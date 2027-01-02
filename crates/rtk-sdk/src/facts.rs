//! Authenticated identity facts and authority-feed heads the endpoint holds (§4.1, §4.3, §5.1,
//! §8.5). These are the endpoint's inputs from services built elsewhere: device-set chains and
//! KT inclusion evidence (served by KT through the broker), committer-admission authorizations
//! (signed by the committing device), and the revocation, burn and KT feed heads. Every input
//! is verified before it is recorded, and no head ever moves backwards.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_env::log::{Step, note};
pub use rtk_identity::RecoveryBinding;
use rtk_identity::{
    CommitterAdmission, DeviceSet, DeviceSetChange, IdentityAuthorityKeyCertificate,
    KtAdmissionEvidence, OrgRoot,
};
use rtk_proto::{
    BurnNotice, DeviceCertificate, FeedHead, KeyPackageRef, KtTreeHead, PrincipalCredential,
    Signed, Statement, Tombstone,
};
use rtk_types::{
    DeviceId, Generation, Outcome, PrincipalId, SecurityBounds, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::device_changes::{ByCertificate, KeysOfRemoved};
use crate::endpoint::{Ctx, TrustAnchors};
use crate::error::{Result, SdkError};
use crate::sequencer::Partner;
use crate::store::{Tx, kind, seq_key};

pub use rtk_identity::history::{ChainEntry, DeviceRemoval, KeyRotationRecord, RecoveryChange};
use rtk_identity::history::{DeviceLists, LONGEST};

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

    /// Whether it is evidence of `certificate` for an admission, which rests on the principal's own
    /// lookup (§4.3).
    fn shows(&self, certificate: &DeviceCertificate) -> bool {
        self.of_principal() && self.lookup.entry.devices.contains(certificate)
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

/// How a principal came to its devices, as somebody shows it to members who may know fewer of them.
/// Every step is signed by one before it, back to the first device. A step can be left out at its
/// end, never put in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeviceHistory {
    chain: Vec<ChainEntry>,
    recovery_key: Option<VerifyingKey>,
    recovery_binding: Option<Signed<RecoveryBinding>>,
    recovery_changes: Vec<RecoveryChange>,
    removals: Vec<DeviceRemoval>,
    rotations: Vec<KeyRotationRecord>,
}

impl DeviceHistory {
    /// Rebuild only against the credential and first device the reader already knows.
    pub(crate) fn with_identity(
        &self,
        held: &PrincipalFacts,
        principal: PrincipalId,
    ) -> Result<PrincipalFacts> {
        let shown = self;
        if shown.chain.first() != held.chain.first()
            || DeviceLists::too_long(
                shown.chain.len(),
                shown.removals.len(),
                shown.recovery_changes.len(),
                shown.rotations.len(),
            )
            || shown
                .chain
                .iter()
                .any(|entry| entry.certificate.statement.principal != principal)
        {
            return Err(Outcome::NotAdmitted.into());
        }
        DeviceLists::check_limits(&shown.chain, shown.recovery_changes.len(), &shown.rotations)?;
        let facts = PrincipalFacts {
            chain: shown.chain.clone(),
            recovery_key: shown.recovery_key,
            recovery_binding: shown.recovery_binding.clone(),
            recovery_changes: shown.recovery_changes.clone(),
            removals: shown.removals.clone(),
            rotations: shown.rotations.clone(),
            ..held.clone()
        };
        Ok(facts)
    }
}

/// The devices of `principal` as `shown` has them at the sequenced time `at`, alike at every member, or
/// `None` where it is no human. What a member holds of `principal` itself is only its kind and its
/// first device, which never change and which nobody can put a member of the group in without. The
/// kind is read first: what admitted another principal's first device rests on certificates and log
/// entries that are older at one member than at another. A member that cannot read even what it needs
/// says that it may be the one that is wrong ([`Ctx::unjudged`]).
///
/// [`Ctx::unjudged`]: crate::endpoint::Ctx::unjudged
pub(crate) fn human_devices_shown(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: PrincipalId,
    shown: &DeviceHistory,
    at: Timestamp,
) -> Result<Option<DeviceSet>> {
    let trust = &ctx.inner.trust;
    let Some(held) = load(ctx.tx, principal)? else {
        ctx.unjudged.set(true);
        return Err(Outcome::PolicyInputStale.into());
    };
    if held.credential.statement.kind != rtk_proto::PrincipalKind::Human {
        return Ok(None);
    }
    let facts = shown.with_identity(&held, principal)?;
    match facts.device_set_with_trust(ctx.tx, at, trust) {
        Ok(devices) => Ok(Some(devices)),
        Err(error) => {
            if crate::receive::verdict(held.device_set_with_trust(ctx.tx, at, trust))?.is_err() {
                ctx.unjudged.set(true);
            }
            Err(error)
        }
    }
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

    /// These facts as a stranger needs them: as far as the log shows them now, and without every
    /// older lookup that did. `None` when the log shows no state of them that has all of `devices`.
    ///
    /// A device nobody published yet is left out: whoever announced it, or an authority that is
    /// away, would otherwise keep everybody from being introduced to the others.
    pub(crate) fn for_stranger(self, devices: &[DeviceCertificate]) -> Option<Self> {
        let (certificates, changed_at) = self.longest_shown(devices)?;
        let mut facts = self;
        let kept = |after: usize, at: Timestamp| (after, Some(at)) <= (certificates, changed_at);
        facts.chain.truncate(certificates);
        facts.removals.retain(|change| {
            kept(
                change.after_certificates,
                change.removal.statement.removed_at,
            )
        });
        facts
            .rotations
            .retain(|change| kept(change.after_certificates, change.rotation.rotated_at));
        facts.recovery_changes.retain(|change| {
            kept(
                change.after_certificates,
                change.rotation.statement.rotated_at,
            )
        });
        Some(facts.with_newest_lookup())
    }

    /// The last state of this history, as its number of certificates and the time of its last
    /// change after them, whose active devices the newest lookup lists and include `devices`. One
    /// from before a removal held here would call a device active that is not (§4.7). The signatures
    /// were checked when the facts were recorded.
    fn longest_shown(&self, devices: &[DeviceCertificate]) -> Option<(usize, Option<Timestamp>)> {
        let listed = &self.newest_lookup()?.lookup.entry.devices;
        let removals = self.removals.iter().map(|change| {
            let removal = &change.removal.statement;
            let at = (change.after_certificates, removal.removed_at);
            (at, removal.device, None)
        });
        let rotations = self.rotations.iter().map(|change| {
            let rotation = &change.rotation;
            let at = (change.after_certificates, rotation.rotated_at);
            (at, rotation.device, Some(rotation.new_key))
        });
        let mut changes: Vec<_> = removals.chain(rotations).collect();
        changes.sort_by_key(|(at, ..)| *at);
        let mut changes = changes.into_iter().peekable();
        // Each active device with its certificate as admitted and as each rotation left it: a leaf
        // and the log may stand at different ones while a rotation goes round ([`listed_device`]).
        type Active = BTreeMap<DeviceId, Vec<DeviceCertificate>>;
        let mut active = Active::new();
        let removed: BTreeSet<DeviceId> = self
            .removals
            .iter()
            .map(|change| change.removal.statement.device)
            .collect();
        let shown = |active: &Active| {
            active.iter().all(|(device, held)| {
                !removed.contains(device) && held.iter().any(|held| listed.contains(held))
            }) && devices.iter().all(|leaf| {
                active
                    .get(&leaf.device)
                    .is_some_and(|held| held.contains(leaf))
            })
        };
        let mut last = None;
        for (index, entry) in self.chain.iter().enumerate() {
            let certificate = &entry.certificate.statement;
            active.insert(certificate.device, vec![certificate.clone()]);
            if shown(&active) {
                last = Some((index + 1, None));
            }
            while let Some(((_, at), device, key)) =
                changes.next_if(|((after, _), ..)| *after == index + 1)
            {
                match key {
                    None => {
                        active.remove(&device);
                    }
                    Some(key) => {
                        if let Some(held) = active.get_mut(&device) {
                            held.push(DeviceCertificate {
                                device_key: key,
                                admitted_by: rtk_proto::Admitter::Device(device),
                                ..held[0].clone()
                            });
                        }
                    }
                }
                if shown(&active) {
                    last = Some((index + 1, Some(at)));
                }
            }
        }
        last
    }

    /// These facts without every lookup the newest one replaces.
    pub(crate) fn with_newest_lookup(mut self) -> Self {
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
        let known = match held {
            Some(held) => {
                let set = held.device_set_with_trust(tx, now, trust)?;
                set.active_devices()
                    .filter_map(|device| set.device(device))
                    .map(rtk_identity::Device::current_certificate)
                    .collect()
            }
            None => Vec::new(),
        };
        let newest = held
            .into_iter()
            .chain([self])
            .filter_map(Self::newest_lookup)
            .max_by_key(|proof| proof.lookup.head.size);
        let set = self.device_set_with_trust(tx, now, trust)?;
        Ok(set
            .active_devices()
            .filter_map(|device| set.device(device))
            .all(|device| {
                known.contains(&device.current_certificate())
                    || newest.is_some_and(|proof| {
                        listed_device(self, device, &proof.lookup.entry.devices)
                    })
            }))
    }

    /// Whether the newest lookup lists `device`.
    pub(crate) fn lists(
        &self,
        tx: &Tx<'_>,
        device: DeviceId,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<bool> {
        let set = self.device_set_with_trust(tx, now, trust)?;
        Ok(set.device(device).is_some_and(|device| {
            self.newest_lookup()
                .is_some_and(|proof| listed_device(self, device, &proof.lookup.entry.devices))
        }))
    }

    /// Whether the newest lookup is recent enough for an admission to rest on (§4.3 check (b)).
    pub(crate) fn log_recent(
        &self,
        tx: &Tx<'_>,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<bool> {
        let bound = crate::operational::bounds(tx)?.kt_max_staleness();
        let log = crate::partner::log_of(tx, trust, self.credential.statement.org);
        let Ok(log) = crate::receive::verdict(log)? else {
            return Ok(false);
        };
        Ok(self
            .newest_lookup()
            .and_then(|proof| proof.witnessed_at(&log.kt, now))
            .is_some_and(|at| now.saturating_since(at) <= bound))
    }

    /// Whether the newest lookup stays fresh for half of what admissions allow, and shows every
    /// active device: what a daemon keeps true of its own principal and of whoever it admits.
    pub(crate) fn log_current(
        &self,
        tx: &Tx<'_>,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<bool> {
        let half = crate::operational::bounds(tx)?
            .kt_max_staleness()
            .as_millis()
            / 2;
        let log = crate::partner::log_of(tx, trust, self.credential.statement.org);
        let Ok(log) = crate::receive::verdict(log)? else {
            return Ok(false);
        };
        Ok(self
            .newest_lookup()
            .and_then(|proof| proof.witnessed_at(&log.kt, now))
            .is_some_and(|at| now.saturating_since(at).as_millis() <= half)
            && self.in_log(tx, None, now, trust)?)
    }

    /// Whether the newest lookup was made when the log had grown as far as this endpoint has seen it
    /// grow. What changed in the log since an earlier one may be about this principal.
    pub(crate) fn log_seen(&self, tx: &Tx<'_>, trust: &TrustAnchors) -> Result<bool> {
        let log = crate::partner::log_of(tx, trust, self.credential.statement.org);
        let Ok(log) = crate::receive::verdict(log)? else {
            // Nothing is read there any more.
            return Ok(true);
        };
        let seen = crate::verification::known_kt_head(tx, &log)?;
        let held = self.newest_lookup().map(|proof| proof.lookup.head.size);
        Ok(held >= seen.map(|note| note.head().size))
    }

    /// Whether the newest lookup still tells which names this principal has: nothing newer of the log is
    /// known, or it was made at most five minutes ago. A log that never stops growing would otherwise
    /// leave nobody a name.
    pub(crate) fn names_count(
        &self,
        tx: &Tx<'_>,
        now: Timestamp,
        trust: &TrustAnchors,
    ) -> Result<bool> {
        const COUNTS: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(5);
        let log = crate::partner::log_of(tx, trust, self.credential.statement.org);
        let Ok(log) = crate::receive::verdict(log)? else {
            return Ok(false);
        };
        let at = self
            .newest_lookup()
            .and_then(|proof| proof.witnessed_at(&log.kt, now));
        Ok(at.is_some_and(|at| now.saturating_since(at) <= COUNTS) || self.log_seen(tx, trust)?)
    }

    /// This card with the credential issued last, its own or the one `held` has.
    pub(crate) fn with_last_issued(mut self, held: &Self, now: Timestamp) -> Self {
        let (own, other) = (&self.credential.statement, &held.credential.statement);
        // One that a clock ran ahead for was issued again with an earlier date.
        let later = own.issued_at > other.issued_at
            && own.issued_at <= now
            && !rtk_identity::replaces(own, other, now);
        if !later && !rtk_identity::replaces(other, own, now) {
            self.credential = held.credential.clone();
            self.authority = held.authority.clone();
        }
        self
    }

    /// Whether this history is `earlier`, or that with more behind each of its lists.
    fn extends(&self, earlier: &Self) -> bool {
        self.chain.starts_with(&earlier.chain)
            && self.removals.starts_with(&earlier.removals)
            && self.rotations.starts_with(&earlier.rotations)
            && self.recovery_changes.starts_with(&earlier.recovery_changes)
    }

    fn verify_first_code(&self) -> Result<()> {
        let first = self
            .chain
            .first()
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        match (&self.recovery_key, &self.recovery_binding) {
            (None, None) => {}
            (Some(key), Some(binding)) if binding.statement.key == *key => {
                check_binding(binding, self.principal(), &first.certificate.statement)?;
            }
            _ => return Err(SdkError::Outcome(Outcome::NotAdmitted)),
        }
        Ok(())
    }

    /// Who hears of a first recovery code learns it from the journal (`crate::first_code`), one member
    /// after the other. So facts without one say nothing against the one held, and facts that name one
    /// where none is held are taken without it. Where a device or a later code rests on it, they are
    /// left as they are, for [`record`] to refuse until the journal is read.
    pub(crate) fn keep_first_code(&mut self, held: &Self) -> Result<()> {
        // Even when two statements name the same key, verify the incoming evidence
        // before retaining the original statement and its date.
        self.verify_first_code()?;
        let unnamed = self.recovery_key.is_none() && self.recovery_binding.is_none();
        let rests_on_it = !self.recovery_changes.is_empty()
            || self.chain.iter().any(|entry| {
                matches!(
                    entry.certificate.statement.admitted_by,
                    rtk_proto::Admitter::RecoverySigner(_)
                )
            });
        if unnamed
            || self.recovery_key == held.recovery_key
            || (held.recovery_key.is_none() && !rests_on_it)
        {
            self.recovery_key = held.recovery_key;
            self.recovery_binding = held.recovery_binding.clone();
        }
        Ok(())
    }

    pub(crate) fn device_history(&self) -> DeviceHistory {
        DeviceHistory {
            chain: self.chain.clone(),
            recovery_key: self.recovery_key,
            recovery_binding: self.recovery_binding.clone(),
            recovery_changes: self.recovery_changes.clone(),
            removals: self.removals.clone(),
            rotations: self.rotations.clone(),
        }
    }

    /// These facts with the credential `held` has, where that renews the one here: what somebody
    /// recorded before a renewal never takes the principal back to the earlier one (§4.1).
    fn with_latest_credential(mut self, held: Option<&Self>, now: Timestamp) -> Self {
        if let Some(held) = held
            && rtk_identity::replaces(&self.credential.statement, &held.credential.statement, now)
        {
            self.credential = held.credential.clone();
            self.authority = held.authority.clone();
        }
        self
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
        self.device_set_behind(now, root)
    }

    /// The device set by the root behind the key that signed the credential.
    pub(crate) fn device_set_behind(
        &self,
        now: Timestamp,
        root: Result<OrgRoot>,
    ) -> Result<DeviceSet> {
        self.rebuild_device_set(now, root, None)
    }

    /// `held` is what this history was before, where it is known: what is new since then followed all
    /// of that.
    fn rebuild_device_set(
        &self,
        now: Timestamp,
        root: Result<OrgRoot>,
        held: Option<&Self>,
    ) -> Result<DeviceSet> {
        if self.removals.iter().any(|r| {
            r.after_certificates == 0
                || r.after_certificates > self.chain.len()
                || (r.signed_after).is_some_and(|at| at == 0 || at >= r.after_certificates)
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
        self.verify_first_code()?;
        if first.proof != rtk_identity::DeviceProof::Enrollment {
            return Err(Outcome::NotAdmitted.into());
        }
        let history_root = root.as_ref().ok().cloned();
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
                now.max(authority.issued_at)
                    .min(last_moment(authority.expiry)),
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
                self.credential.statement.kind,
                self.recovery_key,
            )?
        } else {
            DeviceSet::from_initial(first.certificate.clone(), &first.signer, self.recovery_key)?
        };
        set = set.with_enrolled_controllers(&self.credential.statement)?;
        if let Some(root) = history_root {
            set = set.with_history_root(&root);
        }
        let positions = (self.recovery_changes.iter().map(|r| r.after_certificates))
            .chain(self.rotations.iter().map(|r| r.after_certificates));
        if positions
            .into_iter()
            .any(|position| position == 0 || position > self.chain.len())
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        let mut of_removed = KeysOfRemoved::new();
        // What `held` has too came before what is new.
        let mut changes = ByCertificate::since(self, held);
        for position in 1..=self.chain.len() {
            for changes in &mut changes {
                changes.apply(position, &mut set, &mut of_removed)?;
            }
            if let Some(entry) = rest.get(position - 1) {
                set.admit_certificate(entry.certificate.clone(), &entry.signer, &entry.proof, now)?;
            }
        }
        if set.principal() != self.principal() {
            return Err(SdkError::Outcome(Outcome::NotAdmitted));
        }
        Ok(set)
    }

    /// The part of this history that an item sequenced at `at`, which names `certificate`, rests on
    /// (§4.3, §6.5): what this endpoint learned of the principal's devices since does not count.
    ///
    /// The position orders the history. A date in it only says "no later than", because the clock
    /// that wrote it may have run ahead: an entry is no later than what follows it, and the
    /// certificate and the key an item names are no later than the item. Nor is the device `beside`
    /// that signed something the item carries.
    fn known_at(
        mut self,
        tx: &Tx<'_>,
        at: Timestamp,
        certificate: &DeviceCertificate,
        beside: Option<DeviceId>,
    ) -> Result<Self> {
        // A later certificate cannot pull an authenticated removal back across
        // its journal receipt, even if the signer backdated the removal.
        let mut effective = Vec::new();
        for change in self.removals {
            if crate::identity_journal::removal_receipt(tx, &change.removal)?
                .is_none_or(|receipt| receipt <= at)
            {
                effective.push(change);
            }
        }
        self.removals = effective;
        let named = self.rotations.iter().position(|record| {
            record.rotation.device == certificate.device
                && record.rotation.new_key == certificate.device_key
        });
        let names = |index: usize, record: &KeyRotationRecord| {
            record.rotation.device == certificate.device && named.is_some_and(|last| index <= last)
        };
        let admitted = self
            .chain
            .iter()
            .rposition(|entry| {
                let entry = &entry.certificate.statement;
                entry.issued_at <= at
                    || entry.device == certificate.device
                    || beside == Some(entry.device)
            })
            // There was no time at which the principal had no device.
            .map_or(1, |last| last + 1);
        let changed = self
            .removals
            .iter()
            .filter(|entry| entry.removal.statement.removed_at <= at)
            .map(|entry| entry.after_certificates)
            .chain(
                self.recovery_changes
                    .iter()
                    .filter(|entry| entry.rotation.statement.rotated_at <= at)
                    .map(|entry| entry.after_certificates),
            );
        let known = changed.fold(admitted, usize::max);
        self.chain.truncate(known);
        self.removals.retain(|entry| {
            entry.after_certificates < known || entry.removal.statement.removed_at <= at
        });
        self.recovery_changes.retain(|entry| {
            entry.after_certificates < known || entry.rotation.statement.rotated_at <= at
        });
        // A rotation in a space precedes its journal entry. The reader's
        // certificate count when it arrived says nothing about unrelated
        // admissions or removals. Place it in the prefix of its own device,
        // including each predecessor required by a signature in this prefix.
        let devices: BTreeSet<_> = self
            .chain
            .iter()
            .map(|entry| entry.certificate.statement.device)
            .collect();
        let mut signers: std::collections::HashSet<_> = self
            .chain
            .iter()
            .map(|entry| entry.signer)
            .chain(self.removals.iter().map(|entry| entry.signer))
            .chain(self.recovery_changes.iter().map(|entry| entry.signer))
            .collect();
        for (index, entry) in self.rotations.iter().enumerate().rev() {
            let rotation = &entry.rotation;
            if names(index, entry)
                || rotation.rotated_at <= at
                || signers.contains(&rotation.new_key)
            {
                signers.insert(rotation.new_key);
                signers.insert(rotation.old_key);
            }
        }
        self.rotations.retain_mut(|entry| {
            entry.after_certificates = entry.after_certificates.min(known);
            devices.contains(&entry.rotation.device) && signers.contains(&entry.rotation.new_key)
        });
        Ok(self)
    }

    /// The device set at `at`, in which the device of `certificate` holds the key it names: what a
    /// commit sequenced then is judged by. That device may have rotated its key before the commit
    /// and put the new one into the group after it (§4.5). `beside` is the device that signed what the
    /// commit carries, if another one did.
    pub(crate) fn device_set_naming(
        mut self,
        tx: &Tx<'_>,
        at: Timestamp,
        trust: &TrustAnchors,
        certificate: &DeviceCertificate,
        beside: Option<DeviceId>,
    ) -> Result<DeviceSet> {
        let mut reached = self
            .entry(certificate.device)
            .is_some_and(|entry| entry.certificate.statement.device_key == certificate.device_key);
        self.rotations.retain(|record| {
            let rotation = &record.rotation;
            if rotation.device != certificate.device {
                return true;
            }
            let kept = !reached;
            reached |= rotation.new_key == certificate.device_key;
            kept
        });
        self.known_at(tx, at, certificate, beside)?
            .device_set_with_trust(tx, at, trust)
    }

    pub(crate) fn device_lists(&self) -> DeviceLists {
        DeviceLists {
            chain: self.chain.clone(),
            removals: self.removals.clone(),
            recovery_changes: self.recovery_changes.clone(),
            rotations: self.rotations.clone(),
            objection_windows: self.credential.statement.objection_windows.clone(),
        }
    }

    pub(crate) fn too_long(&self) -> bool {
        DeviceLists::too_long(
            self.chain.len(),
            self.removals.len(),
            self.recovery_changes.len(),
            self.rotations.len(),
        )
    }

    /// Refuse `change`, which this device is about to make, where nobody would count it
    /// ([`DeviceLists::has_room`]).
    pub(crate) fn require_room(&self, change: &DeviceSetChange) -> Result<()> {
        self.device_lists().require_room(change)?;
        Ok(())
    }

    /// The date of a change this device adds to this history at `now`: after everything the history
    /// holds, also what a clock that ran ahead dated. A later change of the code or of a device's key is
    /// refused with an earlier date.
    pub(crate) fn next_change_at(&self, now: Timestamp) -> Timestamp {
        self.chain
            .iter()
            .map(|entry| entry.certificate.statement.issued_at)
            .chain(
                self.recovery_binding
                    .iter()
                    .map(|binding| binding.statement.bound_at),
            )
            .chain(
                self.removals
                    .iter()
                    .map(|entry| entry.removal.statement.removed_at),
            )
            .chain(
                self.recovery_changes
                    .iter()
                    .map(|entry| entry.rotation.statement.rotated_at),
            )
            .chain(self.rotations.iter().map(|entry| entry.rotation.rotated_at))
            .map(|at| at.saturating_add(rtk_types::DurationMs::from_millis(1)))
            .fold(now, Timestamp::max)
    }

    /// Every key this principal's authenticated history ever certified for one of its devices.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &VerifyingKey> {
        self.chain
            .iter()
            .map(|entry| &entry.certificate.statement.device_key)
            .chain(self.rotations.iter().map(|entry| &entry.rotation.new_key))
    }

    /// Every key this principal's authenticated history gives `device`.
    pub(crate) fn keys_of(&self, device: DeviceId) -> impl Iterator<Item = &VerifyingKey> {
        let admitted = self
            .chain
            .iter()
            .map(|entry| &entry.certificate.statement)
            .filter(move |certificate| certificate.device == device)
            .map(|certificate| &certificate.device_key);
        let rotated = self
            .rotations
            .iter()
            .map(|entry| &entry.rotation)
            .filter(move |rotation| rotation.device == device)
            .map(|rotation| &rotation.new_key);
        admitted.chain(rotated)
    }

    /// The handles the newest KT entry held here gives this principal (§13.9).
    pub(crate) fn active_handles(&self) -> impl Iterator<Item = &str> {
        self.kt
            .iter()
            .max_by_key(|proof| proof.lookup.head.size)
            .into_iter()
            .flat_map(|proof| handles_of(&proof.lookup.entry))
    }

    /// The handle the newest lookup gives this principal, and when witnesses signed that, unless it
    /// is too long ago for an admission to rest on. `log` is its org's, `None` where this endpoint
    /// trusts none.
    pub(crate) fn logged_handle(
        &self,
        now: Timestamp,
        bound: rtk_types::DurationMs,
        log: Option<&KtTrust>,
    ) -> Option<(&str, Option<Timestamp>)> {
        let newest = self.kt.iter().max_by_key(|proof| proof.lookup.head.size)?;
        let at = log
            .and_then(|log| newest.witnessed_at(log, now))
            .filter(|at| now.saturating_since(*at) <= bound);
        Some((handles_of(&newest.lookup.entry).next()?, at))
    }

    /// The chain entry that certifies `device`.
    pub(crate) fn entry(&self, device: DeviceId) -> Option<&ChainEntry> {
        self.chain
            .iter()
            .rev()
            .find(|entry| entry.certificate.statement.device == device)
    }

    /// The newest KT evidence for `device`, as it stands after its key rotations (§4.5).
    pub(crate) fn kt_evidence(
        &self,
        tx: &Tx<'_>,
        device: DeviceId,
        trust: &KtTrust,
        org_trust: &TrustAnchors,
        now: Timestamp,
        max_age: rtk_types::DurationMs,
    ) -> Result<KtAdmissionEvidence> {
        let certificate = self
            .device_set_with_trust(tx, now, org_trust)?
            .device(device)
            .map(rtk_identity::Device::current_certificate)
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        let proof = self
            .kt
            .iter()
            .filter(|proof| proof.shows(&certificate))
            .max_by_key(|p| p.lookup.head.size)
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
        evidence(proof, &certificate, trust, now, max_age)
    }

    /// KT evidence for `certificate` as an item sequenced at `at` needs it (§4.3 check (b)), from
    /// what is held here and the lookups `presented` with the item: one that was fresh then,
    /// whenever this endpoint reads the item, or one made later that still shows the certificate.
    pub(crate) fn kt_evidence_at<'a>(
        &'a self,
        presented: Option<&'a [KtProof]>,
        certificate: &DeviceCertificate,
        trust: &KtTrust,
        (now, at): (Timestamp, Timestamp),
        max_age: rtk_types::DurationMs,
    ) -> Result<(KtAdmissionEvidence, &'a rtk_kt::KtEntry)> {
        // The clocks of the witnesses, the broker and this machine differ by a little.
        const SKEW: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(1);
        let mut proofs: Vec<_> = self
            .kt
            .iter()
            .chain(presented.unwrap_or_default())
            .filter(|proof| proof.shows(certificate))
            .collect();
        proofs.sort_by_key(|proof| std::cmp::Reverse(proof.lookup.head.size));
        let mut refused = SdkError::Outcome(Outcome::PolicyInputStale);
        for proof in proofs {
            let later = proof
                .checkpoint
                .signatures()
                .iter()
                .filter_map(|signature| rtk_kt::Cosignature::from_note_signature(signature).ok())
                .map(|signature| Timestamp::from_millis(signature.timestamp.saturating_mul(1000)))
                .filter(|signed| *signed > at && *signed <= now.saturating_add(SKEW));
            for judged in std::iter::once(at).chain(later) {
                match evidence(proof, certificate, trust, judged, max_age) {
                    Ok(evidence) => {
                        return Ok((
                            KtAdmissionEvidence {
                                head_at: evidence.head_at.min(at),
                                ..evidence
                            },
                            &proof.lookup.entry,
                        ));
                    }
                    Err(error) => refused = error,
                }
            }
        }
        Err(refused)
    }
}

/// The last moment something that ends at `expiry` counts.
fn last_moment(expiry: Timestamp) -> Timestamp {
    Timestamp::from_millis(expiry.as_millis().saturating_sub(1))
}

/// When the credential and the authority certificate of `facts` are judged for an item sequenced at
/// `at` and read at `now`.
fn judged_at(facts: &PrincipalFacts, now: Timestamp, at: Timestamp) -> Timestamp {
    at.max(facts.credential.statement.issued_at)
        .max(facts.authority.issued_at)
        .min(now)
}

/// Whether the org vouched for the principal of `facts` when an item was sequenced at `at`, which
/// this endpoint reads at `now` (§4.1). Credentials and authority certificates are issued again,
/// and only the latest is kept, so one issued since `at` counts. The root's present state counts
/// too: nothing rests on one that is declared compromised.
///
/// A credential held here that had lapsed by then is `policy-input-stale`. The broker takes
/// nothing from a principal whose credential lapsed, so there is a renewal that has not arrived.
pub(crate) fn standing_at(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    facts: &PrincipalFacts,
    now: Timestamp,
    at: Timestamp,
) -> Result<PrincipalCredential> {
    let judged = judged_at(facts, now, at);
    if judged >= facts.credential.statement.expiry {
        return Err(Outcome::PolicyInputStale.into());
    }
    crate::trust::verify_credential(tx, trust, &facts.credential, &facts.authority, judged)
}

/// `proof` as evidence that the log shows `certificate`, fresh at `now`.
fn evidence(
    proof: &KtProof,
    certificate: &DeviceCertificate,
    trust: &KtTrust,
    now: Timestamp,
    max_age: rtk_types::DurationMs,
) -> Result<KtAdmissionEvidence> {
    let freshness = rtk_kt::evaluate_freshness(
        &proof.checkpoint,
        None,
        &[],
        &trust.witnesses,
        now,
        max_age,
        &trust.origin,
        &trust.log_key,
    )?;
    rtk_kt::require_inclusion_at_fresh_head(
        &freshness,
        &proof.lookup,
        trust.vrf,
        certificate,
        now,
    )?;
    let head = freshness.require_fresh(now)?;
    Ok(KtAdmissionEvidence {
        device: certificate.device,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed: Vec<([u8; 32], Timestamp)>,
    /// The furthest head the broker itself stated. `kt` can be behind it, because witnesses follow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kt_stated: Option<KtTreeHead>,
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

/// What is kept once for the feeds of each broker that sequences spaces of this endpoint: under
/// `name` for the home broker's, and beside it for each of a partner's
/// ([`crate::sequencer::kept_under`]).
fn kept_at(tx: &Tx<'_>, name: &[u8], at: Option<&Partner>) -> Result<Vec<u8>> {
    Ok(match at {
        None => name.to_vec(),
        Some(partner) => {
            let partner = crate::sequencer::kept_under(tx, partner)?;
            [name, b"/", partner.as_slice()].concat()
        }
    })
}

/// How far this endpoint has read the feeds of the partner's broker `at`; none for one never read.
pub(crate) fn partner_marks(tx: &Tx<'_>, at: &Partner) -> Result<Marks> {
    Ok(tx
        .get(kind::SINGLETON, &kept_at(tx, MARKS, Some(at))?)?
        .unwrap_or_default())
}

/// Forget how current the feeds of the partner's broker `at` are, or of every partner's: a restored
/// device reads them anew.
pub(crate) fn forget_partner_marks(tx: &Tx<'_>, at: Option<&Partner>) -> Result<()> {
    match at {
        Some(at) => tx.delete(kind::SINGLETON, &kept_at(tx, MARKS, Some(at))?),
        None => tx.delete_prefix(kind::SINGLETON, &[MARKS, b"/"].concat()),
    }
}

const APPOINTED_FEEDS: &str = "appointed-space-feeds";

/// These heads cover one space. The snapshot evaluator checked the challenge,
/// scope and cursors. Never replace home revocations or KT on this authority.
pub(crate) fn apply_appointed_feeds(
    ctx: &Ctx<'_>,
    space: SpaceId,
    feeds: &AuthorityFeeds,
) -> Result<()> {
    let (Some(revocation), Some(burn)) = (feeds.revocation_head, feeds.burn_head) else {
        return Err(Outcome::PolicyInputStale.into());
    };
    if feeds.kt_head.is_some()
        || feeds.kt_at.is_some()
        || !feeds.revoked_tokens.is_empty()
        || !feeds.tombstones.is_empty()
        || revocation != burn
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if !revocation
        .1
        .is_fresh(ctx.now, ctx.bounds()?.revocation_feed_freshness())
    {
        return Err(SdkError::ClocksApart);
    }
    let old = ctx
        .tx
        .get::<Marks>(APPOINTED_FEEDS, space.as_bytes())?
        .unwrap_or_default();
    advance(old.revocation, revocation)?;
    advance(old.burn, burn)?;
    ctx.tx.put(
        APPOINTED_FEEDS,
        space.as_bytes(),
        &Marks {
            revocation: Some(revocation),
            burn: Some(burn),
            ..Default::default()
        },
    )
}

/// [`marks`] as they count in `space` (§18.1). Its revocations and burns are journaled by the broker
/// that sequences it, so for a partner's space those of that broker stand. The rest is this
/// endpoint's own: what it revoked itself, and the head of its own org's log. The log of the
/// partner is judged where one of its people is (`crate::partner`).
///
/// What the space's state holds as revoked counts too. For a grant that ended by a change of rights or
/// of the members the state is the only place that says so, and a repair or a return that undoes the
/// change undoes that with it.
pub(crate) fn marks_in(ctx: &Ctx<'_>, space: SpaceId) -> Result<Marks> {
    let mut marks = marks(ctx.tx)?;
    if crate::succession::session_key(ctx.tx, space)?.is_some() {
        let read = ctx
            .tx
            .get::<Marks>(APPOINTED_FEEDS, space.as_bytes())?
            .unwrap_or_default();
        (marks.revocation, marks.burn) = (read.revocation, read.burn);
        marks.revoked.extend(read.revoked);
    } else if let Some(partner) = crate::sequencer::partner(ctx.tx, space)? {
        let read = partner_marks(ctx.tx, &partner)?;
        (marks.revocation, marks.burn) = (read.revocation, read.burn);
        marks.revoked.extend(read.revoked);
    }
    if let Some(record) = crate::space::find(ctx.tx, space)? {
        let revoked = record.policy.all_revoked();
        marks.revoked.extend(revoked.map(|(id, _)| id.clone()));
    }
    Ok(marks)
}

/// The marks as they are stored: what whoever writes them back has to begin with, or what this device
/// revoked itself would stay in them for good.
pub(crate) fn stored_marks(tx: &Tx<'_>) -> Result<Marks> {
    Ok(tx.get(kind::SINGLETON, MARKS)?.unwrap_or_default())
}

pub(crate) fn marks(tx: &Tx<'_>) -> Result<Marks> {
    let mut marks = stored_marks(tx)?;
    // A local grant revoke is an authority input immediately. It is also retained in the signed
    // revocation feed when one is available, so every endpoint-side boundary observes the revoke
    // without waiting for a feed round trip.
    marks.revoked.extend(crate::governance::revoked_here(tx)?);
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

/// Whether `principal`'s first device, certified by `first`, bound this recovery signer (§4.6): it
/// signed it, and not before it was a device.
pub(crate) fn check_binding(
    binding: &Signed<RecoveryBinding>,
    principal: PrincipalId,
    first: &rtk_proto::DeviceCertificate,
) -> Result<()> {
    if binding.statement.principal != principal || binding.statement.bound_at < first.issued_at {
        return Err(Outcome::NotAdmitted.into());
    }
    binding.verify(&first.device_key)?;
    Ok(())
}

/// Verify and record `facts`, refusing a chain that does not extend the recorded one.
pub(crate) fn record(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    facts: PrincipalFacts,
) -> Result<()> {
    record_at(tx, trust, now, now, facts)
}

/// [`record`] the facts of a principal presented in an item sequenced at `at`: its credential is
/// judged as it stood then, as [`standing_at`] does.
pub(crate) fn record_at(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    at: Timestamp,
    facts: PrincipalFacts,
) -> Result<()> {
    let held = load(tx, facts.principal())?;
    let facts = facts.with_latest_credential(held.as_ref(), now);
    let known = held.as_ref().is_some_and(|held| {
        held.credential == facts.credential && held.authority == facts.authority
    });
    let credential = if known {
        verify_held(tx, trust, &facts, now, at)?
    } else {
        let judged = judged_at(&facts, now, at);
        crate::trust::verify_credential(tx, trust, &facts.credential, &facts.authority, judged)?
    };
    record_verified(
        tx,
        trust,
        (now, Some(at.min(now))),
        &credential,
        held,
        facts,
    )
}

/// Verify the credential of `held` for an item sequenced at `at`. It was checked when it was taken on.
/// That it has lapsed since is no reason to refuse what the principal's devices say, a removal least
/// of all.
pub(crate) fn verify_held(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    held: &PrincipalFacts,
    now: Timestamp,
    at: Timestamp,
) -> Result<PrincipalCredential> {
    let judged = judged_at(held, now, at)
        .min(last_moment(held.credential.statement.expiry))
        .min(crate::trust::last_valid(&held.authority));
    crate::trust::verify_credential(tx, trust, &held.credential, &held.authority, judged)
}

/// Put `facts` in the place of what is held of their principal: the same credential and evidence with
/// the history that was derived from the journal ([`crate::device_history`]), checked as a whole. This
/// admits nobody anew, so a proof of the principal in their log counts at its own date.
pub(crate) fn record_derived(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    facts: PrincipalFacts,
) -> Result<()> {
    let credential = verify_held(tx, trust, &facts, now, now)?;
    record_verified(tx, trust, (now, None), &credential, None, facts)
}

/// Record `facts` with a credential the org signed again when its root was replaced (§18.6), in the
/// place of whatever is held of the principal: a longer one under the key the org gave up counts no
/// more. What was signed again is judged at its last moment. That it has run out since stops nobody
/// from taking it on, and gives the principal nothing until it is renewed.
pub(crate) fn record_reissued(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    now: Timestamp,
    facts: PrincipalFacts,
) -> Result<()> {
    let held = load(tx, facts.principal())?;
    let last = last_moment(facts.credential.statement.expiry)
        .min(crate::trust::last_valid(&facts.authority));
    let credential =
        crate::trust::verify_credential(tx, trust, &facts.credential, &facts.authority, last)?;
    record_verified(tx, trust, (now, Some(now)), &credential, held, facts)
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
    let held = load(tx, facts.principal())?;
    let facts = facts.with_latest_credential(held.as_ref(), now);
    let credential =
        crate::trust::verify_departed(tx, trust, &facts.credential, &facts.authority, now)?;
    record_verified(tx, trust, (now, None), &credential, held, facts)
}

fn record_verified(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    (now, at): (Timestamp, Option<Timestamp>),
    credential: &PrincipalCredential,
    old: Option<PrincipalFacts>,
    mut facts: PrincipalFacts,
) -> Result<()> {
    if facts.kt.len() > LONGEST || facts.too_long() {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    DeviceLists::check_limits(&facts.chain, facts.recovery_changes.len(), &facts.rotations)?;
    let log = crate::partner::log_of(tx, trust, credential.org)?;
    // Never discard an existing history on a different org's say-so.
    if old
        .as_ref()
        .is_some_and(|held| held.credential.statement.org != credential.org)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    if let Some(old) = &old {
        facts.keep_first_code(old)?;
    }
    for proof in &facts.kt {
        if proof.checkpoint.head().origin != log.kt.origin
            || proof.checkpoint.head() != &proof.lookup.head
        {
            return Err(SdkError::Outcome(Outcome::SignatureInvalid));
        }
        proof.checkpoint.verify_log_signature(&log.kt.log_key)?;
        let entry = rtk_kt::verify_lookup(&proof.lookup, log.kt.vrf)?;
        log.check_entry(trust, entry, false)?;
        if entry.principal != credential.principal_id {
            return Err(SdkError::Outcome(Outcome::NotAdmitted));
        }
    }
    if log.partner().is_some()
        && old.is_none()
        && !facts.kt.iter().any(|proof| {
            if !proof.of_principal() {
                return false;
            }
            if let Some(at) = at {
                // An Add is judged at sequencing. A later fresh lookup also works.
                return proof.witnessed_at(&log.kt, at).is_some()
                    || (now != at && proof.witnessed_at(&log.kt, now).is_some());
            }
            // A Welcome's existing leaves and departed signers need a witnessed
            // historical binding only. Verify the full pinned quorum at its own
            // date. This never renews a proof for a present-day admission.
            proof
                .checkpoint
                .signatures()
                .iter()
                .filter_map(|s| rtk_kt::Cosignature::from_note_signature(s).ok())
                .map(|s| Timestamp::from_millis(s.timestamp.saturating_mul(1000)))
                .any(|when| when <= now && proof.witnessed_at(&log.kt, when).is_some())
        })
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let root = crate::trust::root_behind(tx, trust, credential.org, &facts.authority);
    let extended = old.as_ref().filter(|old| facts.extends(old));
    facts.rebuild_device_set(now, root, extended)?;
    for proof in &facts.kt {
        if let Some((left, right)) =
            crate::verification::kt_conflict(tx, &log, &proof.checkpoint, now)?
        {
            tx.put(
                kind::SINGLETON,
                &log.key(crate::partner::CONFLICT),
                &(left, right),
            )?;
            return Err(rtk_kt::KtError::Contradicted.into());
        }
        let known = crate::verification::known_kt_head(tx, &log)?;
        if known
            .as_ref()
            .is_none_or(|old| old.head().size <= proof.checkpoint.head().size)
        {
            crate::verification::keep_note(tx, &log, &proof.checkpoint)?;
        }
    }
    if facts
        .chain
        .iter()
        .any(|entry| entry.certificate.statement.principal != credential.principal_id)
    {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    if let Some(old) = old {
        if facts
            .removals
            .iter()
            .skip(old.removals.len())
            .any(|r| r.after_certificates < old.chain.len())
            || facts
                .recovery_changes
                .iter()
                .skip(old.recovery_changes.len())
                .any(|r| r.after_certificates < old.chain.len())
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        if old.recovery_key != facts.recovery_key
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
            note!(
                Refused,
                Step::Journal,
                "refused a device-set chain that does not extend the recorded one",
                principal = facts.credential.statement.principal_id,
                held = old.chain.len(),
                offered = facts.chain.len()
            );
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
                    || held.witnessed_at(&log.kt, now) >= proof.witnessed_at(&log.kt, now) => {}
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
    if facts.kt.len() > LONGEST {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    if let Some(proof) = facts
        .kt
        .iter()
        .filter(|proof| {
            proof
                .lookup
                .entry
                .attributes
                .iter()
                .any(|a| matches!(a, rtk_kt::KtAttribute::HandleRename { .. }))
        })
        .max_by_key(|proof| proof.lookup.head.size)
        && proof.witnessed_at(&log.kt, now).is_some()
        && let Some(namespace) = crate::trust::root_in(tx, trust, credential.org)?.namespace()
    {
        crate::org_handles::remember(tx, &proof.lookup.entry, namespace, now)?;
    }
    tx.put(kind::PEER, credential.principal_id.as_bytes(), &facts)
}

/// The certificate check MLS asks applications to run (§4.3 check (a)): the certificate is
/// the recorded certificate of its device in its principal's authenticated chain, and the device
/// was active at `now`, the time of the item. It may name any key the device held up to then. A
/// rotation is known from the principal's journal before the commit that puts the new key into the
/// group, and what MLS authenticates in between is signed with the old one (§4.5).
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
        .known_at(tx, now, cert, None)
        .map_err(|_| rtk_mls::Error::Storage(rtk_mls::KvError::Unavailable))?
        .device_set_with_trust(tx, now, trust)
        .map_err(|_| rtk_mls::Error::Credential)?;
    // The certificate as it stands after the device's authenticated key rotations (§4.5).
    match set.device(cert.device) {
        Some(device) if device.is_active() && held_certificate(&facts, device, cert) => Ok(()),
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

/// The verifying key of a device active now, from the whole authenticated history held here (§4.3).
pub(crate) fn device_key(
    tx: &Tx<'_>,
    now: Timestamp,
    trust: &TrustAnchors,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<VerifyingKey> {
    let facts = load(tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let set = facts.device_set_with_trust(tx, now, trust)?;
    set.device(device)
        .filter(|device| device.is_active())
        .map(|device| device.current_key())
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}

/// Whether `listed`, from the log, names `device` with a key it has or had. A rotated key reaches the
/// leaves of its spaces first and the log last (§4.5), and the rotations held here are signed from
/// each key to the next, so the log's word on one of them is its word on the device.
fn listed_device(
    facts: &PrincipalFacts,
    device: &rtk_identity::Device,
    listed: &[DeviceCertificate],
) -> bool {
    listed.iter().any(|listed| {
        listed.device == device.certificate().device && held_certificate(facts, device, listed)
    })
}

/// Whether `cert` is `device`'s certificate as admitted, or as one of its key rotations left it.
fn held_certificate(
    facts: &PrincipalFacts,
    device: &rtk_identity::Device,
    cert: &DeviceCertificate,
) -> bool {
    device.certificate() == cert
        || facts.rotations.iter().any(|record| {
            let rotation = &record.rotation;
            rotation.device == cert.device
                && DeviceCertificate {
                    device_key: rotation.new_key,
                    admitted_by: rtk_proto::Admitter::Device(cert.device),
                    ..device.certificate().clone()
                } == *cert
        })
}

/// The statement of `signed`, if `device` of `principal`, active at `ctx.now`, signed it: with any key
/// it ever held, because a member that reads an item late knows of later rotations already.
pub(crate) fn sent<'a, T: rtk_proto::Statement + Serialize>(
    ctx: &crate::endpoint::Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    signed: &'a Signed<T>,
) -> Result<&'a T> {
    let trust = &ctx.inner.trust;
    // Active as far as anything held here says, whatever date a removal carries.
    device_key(ctx.tx, ctx.now, trust, principal, device)?;
    let keys = device_keys_at(ctx.tx, ctx.now, trust, principal, device)?;
    verify_with_one(signed, &keys)?;
    Ok(&signed.statement)
}

/// Every key `device` ever held, the latest first, if it was active at `at`: one of them signed
/// what it sent then (§4.5), wherever that stands to the commit that installed a new key, and
/// whichever clock dated the rotation.
pub(crate) fn device_keys_at(
    tx: &Tx<'_>,
    at: Timestamp,
    trust: &TrustAnchors,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<Vec<VerifyingKey>> {
    let facts = load(tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let certificate = &facts
        .entry(device)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
        .certificate
        .statement;
    let set = facts
        .clone()
        .known_at(tx, at, certificate, None)?
        .device_set_with_trust(tx, at, trust)?;
    let held = set
        .device(device)
        .filter(|held| held.is_active())
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let rotated = facts
        .rotations
        .iter()
        .rev()
        .map(|record| &record.rotation)
        .filter(|rotation| rotation.device == device)
        .map(|rotation| rotation.new_key);
    Ok(rotated
        .chain(std::iter::once(held.certificate().device_key))
        .collect())
}

/// Whether one of `keys`, as [`device_keys_at`] gives them, signed `signed`.
pub(crate) fn verify_with_one<T: Statement + Serialize>(
    signed: &Signed<T>,
    keys: &[VerifyingKey],
) -> Result<()> {
    if keys.iter().any(|key| signed.verify(key).is_ok()) {
        Ok(())
    } else {
        Err(Outcome::SignatureInvalid.into())
    }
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

/// The member at `slot` of a space ([`crate::chain::slot`]).
pub(crate) fn principal_at(tx: &Tx<'_>, slot: DeviceId) -> Result<Option<PrincipalId>> {
    if let Some(principal) = principal_of(tx, slot)? {
        return Ok(Some(principal));
    }
    for (_, facts) in tx.scan::<PrincipalFacts>(kind::PEER, &[])? {
        let principal = facts.principal();
        if facts.chain.iter().any(|entry| {
            rtk_proto::qualified_device(principal, entry.certificate.statement.device) == slot
        }) {
            return Ok(Some(principal));
        }
    }
    Ok(None)
}

/// Who sent `header` ([`signed_by`]).
pub(crate) fn sender(tx: &Tx<'_>, header: &rtk_proto::SignedHeader) -> Result<Option<PrincipalId>> {
    signed_by(tx, header.statement.sender_device, header)
}

/// Who signed `statement` as `device`, a number that two people can have. If no key that this
/// endpoint knows verifies it, the one who had the number first.
pub(crate) fn signed_by<T: rtk_proto::Statement>(
    tx: &Tx<'_>,
    device: DeviceId,
    statement: &Signed<T>,
) -> Result<Option<PrincipalId>> {
    match signer(tx, device, |key| statement.verify(key).is_ok())? {
        Some(principal) => Ok(Some(principal)),
        None => principal_of(tx, device),
    }
}

/// Resolve a signed device number against its certified keys (§4.1).
/// On a collision the cached owner is only a hint.
pub(crate) fn signer(
    tx: &Tx<'_>,
    device: DeviceId,
    verifies: impl Fn(&VerifyingKey) -> bool,
) -> Result<Option<PrincipalId>> {
    let Some(first) = principal_of(tx, device)? else {
        return Ok(None);
    };
    if let Some(facts) = load(tx, first)?
        && facts.keys_of(device).any(&verifies)
    {
        return Ok(Some(first));
    }
    for (_, facts) in tx.scan::<PrincipalFacts>(kind::PEER, &[])? {
        if facts.principal() != first && facts.keys_of(device).any(&verifies) {
            return Ok(Some(facts.principal()));
        }
    }
    Ok(None)
}

/// Whether `principal` has, or had, a device with this number. Two people can.
pub(crate) fn has_device(tx: &Tx<'_>, principal: PrincipalId, device: DeviceId) -> Result<bool> {
    Ok(load(tx, principal)?.is_some_and(|facts| facts.keys_of(device).next().is_some()))
}

/// Everybody known here who has, or had, a device with this number.
pub(crate) fn holders(tx: &Tx<'_>, device: DeviceId) -> Result<Vec<PrincipalId>> {
    let mut all = Vec::from_iter(principal_of(tx, device)?);
    if all.is_empty() {
        return Ok(all);
    }
    for (_, facts) in tx.scan::<PrincipalFacts>(kind::PEER, &[])? {
        if !all.contains(&facts.principal()) && facts.keys_of(device).next().is_some() {
            all.push(facts.principal());
        }
    }
    Ok(all)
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
    let mut owners = BTreeMap::new();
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
    if !tx.looking {
        for (id, principal) in &owners {
            tx.put(kind::DEVICE_PRINCIPAL, id.as_bytes(), principal)?;
        }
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
    at: Timestamp,
    admission: Signed<CommitterAdmission>,
) -> Result<()> {
    let statement = &admission.statement;
    let keys = device_keys_at(
        ctx.tx,
        at,
        &ctx.inner.trust,
        statement.committer_principal,
        statement.committer,
    )?;
    verify_with_one(&admission, &keys)?;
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
            note!(
                Refused,
                Step::Journal,
                "authority feed head forked; refused",
                position = new.0.position
            );
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
    }
    Ok(())
}

pub(crate) fn apply_feeds(ctx: &Ctx<'_>, signed: Signed<AuthorityFeeds>) -> Result<()> {
    apply_heads(ctx, signed, None, advance)
}

/// Whether this device holds feeds the broker dated after `feeds`. A held time that has not come was
/// the broker's while its clock ran ahead, and orders nothing.
pub(crate) fn overtaken(
    ctx: &Ctx<'_>,
    feeds: &AuthorityFeeds,
    from: Option<&Partner>,
) -> Result<bool> {
    let marks = match from {
        None => marks(ctx.tx)?,
        Some(partner) => partner_marks(ctx.tx, partner)?,
    };
    let later = |held: Option<Timestamp>, new: Option<Timestamp>| {
        held.filter(|at| *at <= ctx.now)
            .zip(new)
            .is_some_and(|(held, new)| new < held)
    };
    let at = |head: Option<(FeedHead, Timestamp)>| head.map(|(_, at)| at);
    Ok(later(at(marks.revocation), at(feeds.revocation_head))
        || later(at(marks.burn), at(feeds.burn_head)))
}

/// The feeds of a snapshot whose scopes were each compared with what this endpoint applied of them
/// (`secret_gate`). Their one head covers the spaces the endpoint is in now, so it says nothing
/// against a head over others; only its time may not go back.
pub(crate) fn apply_scoped_feeds(
    ctx: &Ctx<'_>,
    signed: Signed<AuthorityFeeds>,
    from: Option<&Partner>,
) -> Result<()> {
    apply_heads(ctx, signed, from, |old, new| {
        if old.is_some_and(|(_, at)| new.1 < at) {
            return Err(SdkError::Outcome(Outcome::PolicyInputStale));
        }
        Ok(())
    })
}

impl Marks {
    pub(crate) fn check_heads(&self, kt: KtTreeHead) -> Result<()> {
        check_log_head(self.kt, kt)?;
        check_log_head(self.kt_stated, kt)
    }
}

pub(crate) fn check_log_head(previous: Option<KtTreeHead>, kt: KtTreeHead) -> Result<()> {
    if let Some(old) = previous
        && (kt.tree_size < old.tree_size
            || (kt.tree_size == old.tree_size && kt.root_hash != old.root_hash))
    {
        note!(
            Refused,
            Step::Journal,
            "the server's log of keys went back behind a head it had stated",
            stated = old.tree_size,
            now = kt.tree_size
        );
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    Ok(())
}

fn apply_heads(
    ctx: &Ctx<'_>,
    signed: Signed<AuthorityFeeds>,
    from: Option<&Partner>,
    advance: impl Fn(Option<(FeedHead, Timestamp)>, (FeedHead, Timestamp)) -> Result<()>,
) -> Result<()> {
    let sequencer = from.map_or(ctx.inner.trust.broker, |partner| partner.key);
    let feeds = signed.verify(&sequencer)?.clone();
    if feeds.kt_at.is_some() != feeds.kt_head.is_some() {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    if [feeds.revocation_head, feeds.burn_head]
        .into_iter()
        .map(|head| head.map(|(_, at)| at))
        .chain([feeds.kt_at])
        .flatten()
        .any(|at| at.is_ahead_of(ctx.now))
    {
        return Err(SdkError::ClocksApart);
    }
    let mut marks = match from {
        None => stored_marks(ctx.tx)?,
        Some(partner) => partner_marks(ctx.tx, partner)?,
    };
    let private_heads = kept_at(ctx.tx, b"private-authority-heads-v2", from)?;
    let (mut revocation_private, mut burn_private): (bool, bool) = ctx
        .tx
        .get(kind::SINGLETON, &private_heads)?
        .unwrap_or_default();
    // Version 2 blinds private journal digests. Rebind each hash namespace once, while
    // retaining the existing position and timestamp checks for old endpoint stores (§8.5).
    // A held time that has not come was the broker's while its clock ran ahead. It orders nothing;
    // the position and the hash still do.
    let check_head =
        |old: Option<(FeedHead, Timestamp)>, new: (FeedHead, Timestamp), private: bool| {
            let old = old.map(|(mut head, at)| {
                if !private {
                    head.hash = new.0.hash;
                }
                (head, if at > ctx.now { new.1 } else { at })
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
        marks.check_heads(kt)?;
        marks.kt_stated = Some(kt);
        // The broker alone states this head. It does not take the place of one that independent
        // witnesses cosigned while that one counts: the label of a space rests on them (§7.6), and
        // it would fall at every regular read of these feeds.
        let witnessed = marks.kt_witnesses > 0
            && within(marks.kt_at, ctx.now, ctx.bounds()?.kt_max_staleness());
        if !witnessed {
            marks.kt = Some(kt);
            // A replay proves only the original observation; receiving it again adds no freshness.
            if marks.kt_at.filter(|at| *at <= ctx.now) > feeds.kt_at {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            marks.kt_at = feeds.kt_at;
            marks.kt_witnesses = 0;
            marks.observed.clear();
        }
    }
    ctx.tx
        .put(kind::SINGLETON, &kept_at(ctx.tx, MARKS, from)?, &marks)?;
    for tombstone in feeds.tombstones {
        if let Some(notice) = verify_tombstone(ctx, &tombstone)? {
            ctx.tx.put(
                "burn-tombstone",
                &seq_key(notice.space, notice.seq),
                &tombstone,
            )?;
            crate::receive::apply_burn_notice(ctx, &notice)?;
        }
    }
    ctx.tx.put(
        kind::SINGLETON,
        &private_heads,
        &(revocation_private, burn_private),
    )?;
    crate::bundle::release_synchronized(ctx)?;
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

/// Whether the broker's feeds have to be read again for this device to stay ready to act: its
/// revocations or burns have used up half of the time they count for, or there is no head of the
/// transparency log that counts. Whoever watches the log takes that away whenever it cannot be
/// checked, and the broker's own word on it is in the same feeds.
pub(crate) fn authority_due(tx: &Tx<'_>, now: Timestamp) -> Result<bool> {
    let marks = marks(tx)?;
    let bounds = crate::operational::bounds(tx)?;
    Ok(feeds_due(&marks, now, &bounds) || !within(marks.kt_at, now, bounds.kt_max_staleness()))
}

/// [`authority_due`] for what the partner's broker `at` says about its spaces.
pub(crate) fn partner_due(tx: &Tx<'_>, now: Timestamp, at: &Partner) -> Result<bool> {
    Ok(feeds_due(
        &partner_marks(tx, at)?,
        now,
        &crate::operational::bounds(tx)?,
    ))
}

fn within(at: Option<Timestamp>, now: Timestamp, bound: rtk_types::DurationMs) -> bool {
    at.is_some_and(|at| at.is_fresh(now, bound))
}

fn feeds_due(marks: &Marks, now: Timestamp, bounds: &SecurityBounds) -> bool {
    let half =
        |bound: rtk_types::DurationMs| rtk_types::DurationMs::from_millis(bound.as_millis() / 2);
    !within(
        marks.revocation.map(|(_, at)| at),
        now,
        half(bounds.revocation_feed_freshness()),
    ) || !within(
        marks.burn.map(|(_, at)| at),
        now,
        half(bounds.burn_sync_max_staleness()),
    )
}

/// The gate of [`require_fresh_authority`] for an action in `space`. What this endpoint's own
/// broker says has to be current for every space, since it journals the revocations of this
/// device; for a space that a partner sequences, so has what that partner's broker says, and the
/// partner has to be trusted still (§18.1). A partner's server that is away stops its own spaces only.
pub(crate) fn require_fresh_in(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    fresh_marks_in(ctx, space).map(drop)
}

/// [`require_fresh_in`], with the marks that then stand in `space`.
pub(crate) fn fresh_marks_in(ctx: &Ctx<'_>, space: SpaceId) -> Result<Marks> {
    fresh_authority_marks(ctx.tx, ctx.now)?;
    let marks = marks_in(ctx, space)?;
    if crate::sequencer::partner(ctx.tx, space)?.is_none() {
        return Ok(marks);
    }
    if !crate::sequencer::followed(ctx, space)?
        || crate::rejoin::resync_held(ctx.tx, space)?
        || !feeds_fresh(&marks, ctx.now, &ctx.bounds()?)
    {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    Ok(marks)
}

/// Whether what a broker's feeds say of revocations and burns is recent enough to act on.
fn feeds_fresh(marks: &Marks, now: Timestamp, bounds: &SecurityBounds) -> bool {
    within(
        marks.revocation.map(|(_, at)| at),
        now,
        bounds.revocation_feed_freshness(),
    ) && within(
        marks.burn.map(|(_, at)| at),
        now,
        bounds.burn_sync_max_staleness(),
    )
}

/// Whether what the own broker's feeds said when they were read just now is too old to act on already.
pub(crate) fn read_too_old(ctx: &Ctx<'_>) -> Result<bool> {
    Ok(!feeds_fresh(&marks(ctx.tx)?, ctx.now, &ctx.bounds()?))
}

pub(crate) fn fresh_authority_marks(tx: &Tx<'_>, now: Timestamp) -> Result<Marks> {
    let marks = current_home_feeds(tx, now)?;
    if crate::rejoin::rejoin_state(tx)?.resync_pending {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(marks)
}

/// The revocation and burn inputs for this appointment only. The caller
/// checks readiness and any separate home authority the action requires.
/// This never clears a device-wide hold.
pub(crate) fn require_appointed_feeds(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if ctx.tx.exists(kind::SINGLETON, crate::partner::CONFLICT)? {
        return Err(Outcome::PolicyDenied.into());
    }
    if crate::rejoin::restore_unresolved(ctx.tx, space)?
        || !crate::sequencer::followed(ctx, space)?
        || !feeds_fresh(&marks_in(ctx, space)?, ctx.now, &ctx.bounds()?)
        || crate::burn_sync::pending(ctx, space)?
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}

fn current_home_feeds(tx: &Tx<'_>, now: Timestamp) -> Result<Marks> {
    // An authenticated log fork is sticky evidence, not an ordinary stale/offline condition.
    // Every effect/secret boundary using this common gate stops with the affected spaces.
    if tx.exists(kind::SINGLETON, crate::partner::CONFLICT)? {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let marks = marks(tx)?;
    let bounds = crate::operational::bounds(tx)?;
    let fresh =
        feeds_fresh(&marks, now, &bounds) && within(marks.kt_at, now, bounds.kt_max_staleness());
    if !fresh {
        note!(
            Refused,
            Step::Policy,
            "refused an effect-starting action under stale authority",
            feeds_fresh = feeds_fresh(&marks, now, &bounds),
            log_read = marks.kt_at
        );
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
    let sequencer =
        crate::succession::retention_key(ctx, tombstone.statement.signed_header.statement.space)?;
    let statement = tombstone.verify(&sequencer)?;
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
        None => signer(
            ctx.tx,
            statement.signed_header.statement.sender_device,
            |key| statement.signed_header.verify(key).is_ok(),
        )?,
    };
    // Explicit/time authorizations do not carry a policy generation. Keep only a reference
    // to the authenticated history used at first verification; later holds cannot invalidate
    // an already committed burn (PRD §8.3, §8.6).
    let proof_digest = generation_key(tombstone)?;
    let verified_generation: Option<rtk_types::Generation> =
        ctx.tx.get("burn-policy-generation", &proof_digest)?;
    let mut roster = if verified_generation.is_some() {
        let mut roster = rtk_retention::integrity::DeviceRoster::new();
        historical_burn_roster(ctx.tx, statement, &mut roster)?;
        roster
    } else {
        let mut roster = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
        if held.as_ref().is_some_and(|held| {
            let device = statement.signed_header.statement.sender_device;
            !rtk_retention::integrity::holds(&roster, device, held.sender)
        }) && matches!(
            statement.burn_authorization,
            rtk_proto::BurnAuthorization::Ceiling { .. }
                | rtk_proto::BurnAuthorization::Projection(_)
                | rtk_proto::BurnAuthorization::TimeBased { .. }
        ) {
            // The held header was authenticated before retirement. Automatic expiry needs
            // its historical signature, not a currently active sender (PRD §8.5–§8.6).
            historical_burn_roster(ctx.tx, statement, &mut roster)?;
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
            let Some(envelope) = crate::space::sealed_envelope(ctx.tx, &record, sealed)? else {
                return Ok(None);
            };
            rtk_retention::policy::Envelope {
                generation: policy_generation,
                ..envelope
            }
        }
        _ => match verified_generation.or(ctx.tx.get(PENDING_POLICY, &proof_digest)?) {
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
    );
    let mut burners: BTreeSet<PrincipalId> = author.into_iter().collect();
    // A later grant cannot authorize an earlier deletion.
    burners.extend(
        ctx.tx
            .get::<BTreeSet<PrincipalId>>(BURNERS, &proof_digest)?
            .unwrap_or_else(|| burners_at(&record.policy, statement)),
    );
    if verified_generation.is_some()
        && let rtk_proto::BurnAuthorization::Explicit(request) = &statement.burn_authorization
        && let Some(requester) =
            rtk_retention::integrity::holder(&roster, request.statement.requester, |key| {
                request.verify(key).is_ok()
            })
    {
        // The exact proof was already authorized, before any later rights withdrawal.
        burners.insert(requester.principal);
    }
    if let rtk_proto::BurnAuthorization::Explicit(request) = &statement.burn_authorization
        && rtk_retention::integrity::holder(&roster, request.statement.requester, |key| {
            request.verify(key).is_ok()
        })
        .is_none_or(|known| request.verify(&known.key).is_err())
        && let Some(principal) = signer(ctx.tx, request.statement.requester, |key| {
            request.verify(key).is_ok()
        })?
        && !rtk_retention::integrity::holds(&roster, request.statement.requester, principal)
        && let Some(key) = device_at(ctx, principal, request.statement.requester, statement.time)?
    {
        // A removed device or another principal with the same device number.
        // Its signature identifies the principal. Check standing at the burn.
        rtk_retention::integrity::enroll(
            &mut roster,
            request.statement.requester,
            rtk_retention::integrity::DeviceAuthority { principal, key },
        );
    }
    if let rtk_proto::BurnAuthorization::Explicit(request) = &statement.burn_authorization
        && let Some(requester) = roster.get_mut(&request.statement.requester)
        && request.verify(&requester.key).is_err()
        && let Some(key) = replaced_key(ctx, requester.principal, request, statement.time)?
    {
        requester.key = key;
    }
    let closure = match statement.burn_authorization {
        rtk_proto::BurnAuthorization::SpaceClose { .. } => Some(
            // The statement precedes the burn in the log. Until this endpoint has it, the burn
            // waits. Once the log has passed the burn without one that counts, nothing authorizes
            // it (§8.6).
            match crate::space_close::proof(ctx.tx, space)? {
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
        rtk_retention::integrity::enroll(
            &mut roster,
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
        if rtk_retention::integrity::holder(&roster, device, |key| header.verify(key).is_ok())
            .is_some_and(|known| header.verify(&known.key).is_ok())
        {
            continue;
        }
        match historical_key(ctx.tx, device, header)? {
            Some(key) if !rtk_retention::integrity::holds(&roster, device, *principal) => {
                rtk_retention::integrity::enroll(
                    &mut roster,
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
    // The tombstone is new. A retained annotation and any authorizing
    // state messages still carry the signatures from their original terms.
    if crate::succession::archive(ctx.tx, space)?
        .is_some_and(|(_, through, _)| statement.seq > through)
    {
        return Ok(None);
    }
    // Each position with the key it counts under, in the log's order.
    let mut prior = statements
        .iter()
        .map(|(_, signed, _)| *signed)
        .chain(std::iter::once(&annotation))
        .map(|signed| Ok((signed.statement.seq, crate::sequencer::key_of(ctx, signed)?)))
        .collect::<Result<Vec<_>>>()?;
    prior.sort_by_key(|(seq, _)| *seq);
    let context = rtk_retention::integrity::BurnVerification {
        prior_sequencers: &prior,
        broker_key: &sequencer,
        devices: &roster,
        annotation: &annotation,
        envelope: &envelope,
        applied_generation: crate::space::header_generation(ctx.tx, &record)?,
        effective_burn: &rtk_retention::policy::timed_class(
            &record.policy.tightenings,
            statement.seq,
            &statement.signed_header.statement,
        ),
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
// Pending is not verified. Keep this distinct from the marker used by proven().
const PENDING_POLICY: &str = "burn-pending-policy";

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
    ctx.tx.put(PENDING_POLICY, &key, &policy.generation)?;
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

/// The principal's device key at `at`, if the device was active then.
fn device_at(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    at: Timestamp,
) -> Result<Option<VerifyingKey>> {
    let Some(facts) = load(ctx.tx, principal)? else {
        return Ok(None);
    };
    let Some(entry) = facts.entry(device) else {
        return Ok(None);
    };
    let certificate = entry.certificate.statement.clone();
    let set = facts
        .known_at(ctx.tx, at, &certificate, None)?
        .device_set_with_trust(ctx.tx, at, &ctx.inner.trust);
    let Ok(set) = crate::receive::verdict(set)? else {
        return Ok(None);
    };
    Ok(set
        .device(device)
        .filter(|entry| entry.is_active())
        .map(|entry| entry.current_key()))
}

/// The key that `request` verifies with among those its device replaced after it signed it (§4.5).
fn replaced_key(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    request: &Signed<rtk_proto::BurnRequest>,
    at: Timestamp,
) -> Result<Option<VerifyingKey>> {
    let Some(facts) = load(ctx.tx, principal)? else {
        return Ok(None);
    };
    let Some(held) = facts.rotations.iter().find(|held| {
        held.rotation.device == request.statement.requester
            && request.verify(&held.rotation.old_key).is_ok()
    }) else {
        return Ok(None);
    };
    let own = crate::identity_journal::is_own(ctx, principal)?;
    let journal = crate::identity_journal::entries(ctx.tx, principal, own)?;
    let Some(replaced) = journal.iter().find(|entry| matches!(&entry.event,
        rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated{rotation,..})) if rotation == &held.rotation)) else {
        // A card may already name the next key. Until the receipt arrives
        // there is no date with which to judge the old one.
        return Err(rtk_retention::Error::Unverifiable("device key rotation receipt").into());
    };
    Ok(rtk_identity::history::previous_key_may_burn(
        replaced.sequenced_at,
        request.statement.requested_at,
        at,
    )
    .then_some(held.rotation.old_key))
}

/// Put the authenticated historical keys on `roster`, for an already verified proof or the held header
/// of an automatic expiry (PRD §8.6). New explicit proofs still need active devices.
fn historical_burn_roster(
    tx: &Tx<'_>,
    tombstone: &Tombstone,
    roster: &mut rtk_retention::integrity::DeviceRoster,
) -> Result<()> {
    let header = &tombstone.signed_header;
    // The key each held when it signed, which it may have replaced since (§4.5).
    let mut add = |device, signed: &dyn Fn(&VerifyingKey) -> bool| {
        for (_, facts) in tx.scan::<PrincipalFacts>(kind::PEER, &[])? {
            let certified = facts
                .chain
                .iter()
                .map(|entry| &entry.certificate.statement)
                .filter(|certificate| certificate.device == device)
                .map(|certificate| certificate.device_key);
            let rotated = facts
                .rotations
                .iter()
                .map(|record| &record.rotation)
                .filter(|rotation| rotation.device == device)
                .map(|rotation| rotation.new_key);
            if let Some(key) = certified.chain(rotated).find(|key| signed(key)) {
                let principal = facts.principal();
                let authority = rtk_retention::integrity::DeviceAuthority { principal, key };
                rtk_retention::integrity::enroll(roster, device, authority);
                return Ok(());
            }
        }
        Err(SdkError::from(rtk_retention::Error::Unverifiable(
            "historical burn signer unavailable",
        )))
    };
    add(header.statement.sender_device, &|key| {
        header.verify(key).is_ok()
    })?;
    if let rtk_proto::BurnAuthorization::Explicit(request) = &tombstone.burn_authorization {
        add(request.statement.requester, &|key| {
            request.verify(key).is_ok()
        })?;
    }
    Ok(())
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
        let space = statement.signed_header.statement.space;
        tombstone.verify(&crate::sequencer::key(ctx, space)?)?;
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

/// Take a deletion that another member shows, as if its server had delivered it. One that doesn't
/// verify changes nothing: whoever sent it must not keep this device out of the conversation.
pub(crate) fn apply_shown_tombstone(
    ctx: &mut Ctx<'_>,
    tombstone: &Signed<Tombstone>,
) -> Result<()> {
    let taken = (|| {
        if has_verified_tombstone(ctx.tx, tombstone)? {
            return Ok(());
        }
        let target = tombstone.statement.message_ref()?;
        if crate::receive::message(ctx.tx, target.space, target.seq)?.is_none() {
            return match verify_tombstone(ctx, tombstone)? {
                Some(notice) => record_burn_notice_only(ctx, &notice),
                None => Ok(()),
            };
        }
        let Some(verified) = verify_tombstone_with(ctx, tombstone, None)? else {
            return Ok(());
        };
        if verified.scope() != rtk_retention::policy::BurnScope::Global {
            return Ok(());
        }
        let notice = verified.notice()?;
        ctx.tx.put(
            "burn-tombstone",
            &seq_key(target.space, target.seq),
            verified.record(),
        )?;
        crate::receive::apply_burn_notice(ctx, &notice)
    })();
    match taken {
        Err(error) if crate::receive::item_error(&error) => {
            rtk_env::log::failure(
                rtk_env::log::Step::Reception,
                &rtk_types::HasOutcome::outcome(&error),
            );
            Ok(())
        }
        taken => taken,
    }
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
) -> Result<bool> {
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
            }
        } else if let rtk_proto::AuthorityEvent::Burn(notice) =
            rtk_codec::from_slice(item.entry.body())?
        {
            record_burn_notice_only(ctx, &notice)?;
        }
    }
    crate::burn_sync::finish(ctx, &mut feed, head)?;
    ctx.tx.put(kind::BURN_FEED, space.as_bytes(), &feed)?;
    crate::verification::judge_waiting(ctx)?;
    Ok(feed.catch_up_ready())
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
    if crate::receive::message(ctx.tx, notice.space, notice.seq)?.is_none() {
        crate::receive::apply_burn_notice(ctx, notice)?;
    }
    Ok(())
}
