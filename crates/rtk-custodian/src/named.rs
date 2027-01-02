//! Whose key it is, checked here (PRD §7.6, §7.11 zero-trust table, §17.5). A custodian that stands
//! apart from its endpoint lets a value out only to a key it can verify itself: that endpoint's
//! breach must not open a value.
//!
//! Root pins two things beside the installation: the org's root and the key-transparency log
//! ([`KeyPins`]). The endpoint then brings evidence for each key it names ([`KeyEvidence`]), and
//! both have to agree:
//!
//! - the org's identity authority says whose key the device's key is, and which controller keys the
//!   device holds apart from the agents ([`NamedDevice`]). Neither a lying endpoint nor the log's
//!   broker can sign that;
//! - the principal's current entry in the log lists the device with that key, the custodian
//!   certificate and those controllers, so the authority cannot say it to this custodian alone, and
//!   what was replaced since does not count.
//!
//! The newest log head accepted is kept with the custodian's state, and an older one or another
//! one of the same size is refused. That the log only grows is what its witnesses cosign; this
//! custodian asks nobody for a consistency proof. A head is fresh for `kt-max-staleness`.
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use rtk_identity::{IdentityAuthorityKeyCertificate, NamedDevice, OrgRoot};
use rtk_proto::{CustodianRecipient, Signed};
use rtk_types::{HasOutcome, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};

/// Only the organization can attest the principal kind and current controller
/// set needed for a reveal. A local admission establishes neither.
pub(crate) struct DecidingDevice {
    pub controllers: Vec<rtk_proto::KeyMaterial>,
    pub kind: Option<rtk_proto::PrincipalKind>,
    pub controller_set: Option<rtk_proto::ControllerSet>,
    pub settled: Vec<rtk_identity::SettledReveal>,
}

/// Whether a security key's touch is what `confirmed` rests on.
pub(crate) fn touches(confirmed: &rtk_proto::CeremonyConfirmation) -> bool {
    matches!(
        confirmed.channel,
        rtk_proto::CeremonyChannel::HardwareAuthenticator(_)
    )
}

/// What root pinned for this custodian.
#[derive(Clone, Debug)]
pub struct KeyPins {
    /// The org whose authority names keys.
    pub root: OrgRoot,
    /// The log's C2SP origin.
    pub origin: String,
    /// The log's signing key.
    pub log_key: rtk_kt::TransparencyPublicKey,
    /// Its lookup key.
    pub vrf: rtk_kt::VrfPublicKey,
    /// Who has to have cosigned its head.
    pub witnesses: rtk_kt::WitnessPolicy,
}

/// The evidence for the key of one device, as the endpoint brings it. Nothing in it is taken on
/// the endpoint's word.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEvidence {
    /// Public transitions only. Each step must continue the custodian's own pin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotations: Vec<rtk_identity::OrgRootStatement>,
    /// The identity authority that named the device, certified by the org's root.
    pub authority: IdentityAuthorityKeyCertificate,
    /// Whose key it is.
    pub named: Signed<NamedDevice>,
    /// The log's head.
    pub checkpoint: rtk_kt::CheckpointNote,
    /// The principal's entry at that head.
    pub lookup: rtk_kt::LookupResponse,
    /// A foreign recipient device's affirmative answer to this share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance: Option<Signed<rtk_proto::SecretAcceptance>>,
}

impl KeyEvidence {
    /// Preflight a lookup the SDK already verified. This provides a useful
    /// diagnostic only. The custodian checks the proof under its own pins.
    pub fn check_publication(
        &self,
        root: &OrgRoot,
        principal: PrincipalId,
        device: rtk_types::DeviceId,
        now: rtk_types::Timestamp,
    ) -> Result<()> {
        let named =
            NamedDevice::verify(&self.named, &self.authority, root, now).map_err(|error| {
                if error.outcome() == Outcome::PolicyInputStale {
                    Error::new(
                        Outcome::PolicyInputStale,
                        "the authority's device name is out of date",
                    )
                } else {
                    Error::policy("the authority did not certify this name")
                }
            })?;
        if named.principal != principal
            || named.device != device
            || self.lookup.entry.principal != principal
        {
            return Err(Error::policy(
                "the name or log entry belongs to another device or principal",
            ));
        }
        require_listed(named, &self.lookup.entry)
    }
}

fn require_listed(named: &NamedDevice, entry: &rtk_kt::KtEntry) -> Result<()> {
    let listed = entry
        .devices
        .iter()
        .any(|listed| listed.device == named.device && listed.device_key == named.key);
    // The authority may have named a key or a custodian that the log does not list yet.
    let unlisted = |reason| Err(Error::new(Outcome::PolicyInputStale, reason));
    if !listed {
        return unlisted("the log does not list the named device's key");
    }
    if let Some(custodian) = &named.custodian
        && !entry.custodian_keys.contains(&custodian.statement)
    {
        return unlisted("the log does not list the named custodian key");
    }
    // The name outlives a change of the controllers; the log's entry does not.
    let in_force = |key: &rtk_proto::KeyMaterial| {
        entry
            .controller_set
            .as_ref()
            .is_some_and(|set| set.keys().contains(key))
    };
    if !named.controllers.iter().all(in_force) {
        return unlisted("the named device holds controllers that are not in force");
    }
    Ok(())
}

fn kt(error: rtk_kt::KtError) -> Error {
    Error::new(error.outcome(), "key-transparency evidence of a named key")
}

impl Custodian {
    /// Check the keys this custodian's endpoint names against `pins` from now on.
    pub fn pin_keys(&self, pins: KeyPins) {
        *self
            .inner
            .pins
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pins);
    }

    pub(crate) fn pins(&self) -> Option<KeyPins> {
        self.inner
            .pins
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Refuse to take in what would go to a named key where no evidence for one could be checked.
    pub(crate) fn can_check_named_keys(&self) -> Result<()> {
        if self.takes_named_keys() || self.pins().is_some() {
            return Ok(());
        }
        self.releases_to_named_keys()
    }

    /// The device `evidence` names for `principal`, checked against what root pinned.
    pub(crate) async fn named_device(
        &self,
        principal: PrincipalId,
        evidence: &KeyEvidence,
    ) -> Result<NamedDevice> {
        let Some(pins) = self.pins() else {
            // Without pins this is the refusal of a custodian that can check nothing.
            self.releases_to_named_keys()?;
            return Err(Error::failed("a named key without pins"));
        };
        self.checked_device(principal, evidence, &pins, None).await
    }

    /// Keep verified changes even if the name brought with them is refused.
    /// An old name without the chain cannot reinstate a retired root on restart.
    async fn follow_root(
        &self,
        pinned: &OrgRoot,
        rotations: &[rtk_identity::OrgRootStatement],
    ) -> Result<OrgRoot> {
        let org = pinned.org();
        let current = |meta: &crate::state::Meta| {
            meta.rotated_roots
                .get(&org)
                .filter(|(installed, _)| *installed == pinned.key())
                .map_or_else(|| pinned.clone(), |(_, held)| held.clone())
        };
        let before = self.read(|state, _| Ok(current(&state.meta))).await?;
        if rotations.is_empty() {
            return Ok(before);
        }
        let now = self.now();
        let mut root = before.clone();
        let rotations = rotations.to_vec();
        let next = self
            .compute(move || -> Result<OrgRoot> {
                for statement in &rotations {
                    if !matches!(statement, rtk_identity::OrgRootStatement::Rotation { .. }) {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    root.apply(statement, now).map_err(|error| {
                        Error::new(error.outcome(), "organization root rotation")
                    })?;
                }
                Ok(root)
            })
            .await??;
        if next != before {
            self.transact(|txn, _| {
                let held = current(txn.meta());
                if held == next {
                    return Ok(());
                }
                if held != before {
                    return Err(Outcome::PolicyInputStale.into());
                }
                txn.meta_mut()
                    .rotated_roots
                    .insert(org, (pinned.key(), next.clone()));
                Ok(())
            })
            .await?;
        }
        Ok(next)
    }

    async fn checked_device(
        &self,
        principal: PrincipalId,
        evidence: &KeyEvidence,
        pins: &KeyPins,
        partner: Option<rtk_types::OrgId>,
    ) -> Result<NamedDevice> {
        let now = self.now();
        let root = self.follow_root(&pins.root, &evidence.rotations).await?;
        let named = NamedDevice::verify(&evidence.named, &evidence.authority, &root, now).map_err(
            |error| Error::new(error.outcome(), "the identity authority's named device"),
        )?;
        if named.principal != principal {
            return Err(Error::policy("the named device is another principal's"));
        }
        let freshness = rtk_kt::evaluate_freshness(
            &evidence.checkpoint,
            None,
            &[],
            &pins.witnesses,
            now,
            self.inner.bounds.kt_max_staleness(),
            &pins.origin,
            // The log's server may have replaced its key since the pins were installed.
            &self.newest_log(&pins.log_key),
        )
        .map_err(kt)?;
        let entry = rtk_kt::principal_entry_at_fresh_head(
            &freshness,
            &evidence.lookup,
            pins.vrf,
            principal,
            now,
        )
        .map_err(kt)?;
        require_listed(named, entry)?;
        self.accept_head(evidence.checkpoint.head(), partner)
            .await?;
        Ok(named.clone())
    }

    /// Keep `head` as the newest one accepted, or refuse it as older than that one or another of
    /// its size.
    async fn accept_head(
        &self,
        head: &rtk_kt::LogHead,
        partner: Option<rtk_types::OrgId>,
    ) -> Result<()> {
        let current = |meta: &crate::state::Meta| match partner {
            Some(org) => meta.partner_heads.get(&org).copied(),
            None => meta.log_head,
        };
        let accepted = (head.size, head.root);
        let behind = |held: &Option<(u64, [u8; 32])>| {
            held.is_some_and(|held| head.size < held.0 || head.size == held.0 && accepted != held)
        };
        let refused = || {
            Error::new(
                Outcome::PolicyInputStale,
                "an older or another log head than the newest one accepted",
            )
        };
        let held = self.read(|state, _| Ok(current(&state.meta))).await?;
        if behind(&held) {
            return Err(refused());
        }
        if held == Some(accepted) {
            return Ok(());
        }
        self.transact(|txn, _| {
            let meta = txn.meta_mut();
            if behind(&current(meta)) {
                return Err(refused());
            }
            if let Some(org) = partner {
                meta.partner_heads.insert(org, accepted);
            } else {
                meta.log_head = Some(accepted);
            }
            Ok(())
        })
        .await
    }

    /// Check that `key` is the one `principal`'s person decides with: the key of `device`, which
    /// holds a controller in force where no agent reaches it, and which is not this custodian's own
    /// device.
    pub(crate) async fn deciding_device(
        &self,
        principal: PrincipalId,
        device: rtk_types::DeviceId,
        key: &rtk_crypto::VerifyingKey,
        evidence: Option<&KeyEvidence>,
        admitted: Option<&crate::ingest::ImportDevice>,
    ) -> Result<DecidingDevice> {
        if let Some(pin) = admitted {
            if pin.principal != principal
                || pin.device != device
                || pin.key != *key
                || pin.controllers.is_empty()
            {
                return Err(Error::policy(
                    "confirmation differs from the administrator's admitted device",
                ));
            }
            let mut controllers = pin.controllers.clone();
            // A device lost, revoked or recovered from elsewhere leaves the log, not this
            // installation (§4.7). Where root pinned a log, it is asked within the bound of §3.9.
            if self.pins().is_some() {
                match evidence {
                    Some(evidence) => {
                        let named = self.named_device(principal, evidence).await?;
                        if named.device != device || named.key != *key {
                            return Err(Error::policy("the evidence is for another key"));
                        }
                        let set = evidence.lookup.entry.controller_set.as_ref();
                        controllers.retain(|key| set.is_some_and(|set| set.keys().contains(key)));
                        if controllers.is_empty() {
                            return Err(Error::new(
                                Outcome::SeparationRequired,
                                "the admitted device's controllers are no longer in force",
                            ));
                        }
                    }
                    None if pin.admitted_at.is_some_and(|at| {
                        at.is_fresh(self.now(), self.inner.bounds.kt_max_staleness())
                    }) => {}
                    None => {
                        return Err(Error::new(
                            Outcome::PolicyInputStale,
                            "no current evidence that the admitted device still stands",
                        ));
                    }
                }
            }
            return Ok(DecidingDevice {
                controllers,
                kind: None,
                controller_set: None,
                settled: Vec::new(),
            });
        }
        self.can_check_named_keys()?;
        let evidence = evidence.ok_or_else(|| {
            Error::new(
                Outcome::PolicyInputStale,
                "no evidence for the confirming device's key",
            )
        })?;
        let named = self.named_device(principal, evidence).await?;
        if named.device != device || named.key != *key {
            return Err(Error::policy("the evidence is for another key"));
        }
        let own = self.inner.keys.custodian_key();
        if named.controller_set.is_none()
            || named.controller_set != evidence.lookup.entry.controller_set
        {
            return Err(Error::new(
                Outcome::PolicyInputStale,
                "controller set differs from the authority declaration",
            ));
        }
        if !matches!(
            named.kind,
            Some(rtk_proto::PrincipalKind::Human | rtk_proto::PrincipalKind::Agent)
        ) || named.controllers.is_empty()
            || !evidence
                .lookup
                .entry
                .attributes
                .contains(&rtk_kt::KtAttribute::DecidingDevice(device))
            || evidence
                .lookup
                .entry
                .custodian_keys
                .iter()
                .any(|certificate| {
                    certificate.custodian_key == own && certificate.device == named.device
                })
        {
            return Err(Error::new(
                Outcome::SeparationRequired,
                "the confirming device holds no controller apart from the agents",
            ));
        }
        Ok(DecidingDevice {
            controllers: named.controllers,
            kind: named.kind,
            controller_set: named.controller_set,
            settled: named.settled,
        })
    }

    /// Check that the person of `principal` gave `confirmed` by touching a security key that is their
    /// controller, on a device where no agent reaches them (§20.1, §25 B3): `key` is that device's,
    /// and the log says the rest. No controller is on such a device itself, so nobody there signs
    /// a grant.
    pub(crate) async fn touching_person(
        &self,
        principal: PrincipalId,
        confirmed: &rtk_proto::CeremonyConfirmation,
        key: &rtk_crypto::VerifyingKey,
        evidence: &[KeyEvidence],
    ) -> Result<DecidingDevice> {
        self.can_check_named_keys()?;
        let evidence = evidence
            .iter()
            .find(|evidence| evidence.named.statement.device == confirmed.device)
            .ok_or_else(|| {
                Error::new(
                    Outcome::PolicyInputStale,
                    "no evidence for the device a security key confirmed on",
                )
            })?;
        let named = self.named_device(principal, evidence).await?;
        if named.device != confirmed.device || named.key != *key {
            return Err(Error::policy("the evidence is for another key"));
        }
        let entry = &evidence.lookup.entry;
        let touched = entry
            .touch_key(confirmed, self.now())
            .filter(|_| named.kind == Some(rtk_proto::PrincipalKind::Human))
            .ok_or_else(|| {
                Error::new(
                    Outcome::SeparationRequired,
                    "a security key's touch does not separate this decision from the agents",
                )
            })?;
        rtk_identity::verify_listed_presence(touched, confirmed)
            .map_err(|error| Error::new(error.outcome(), "the security key's signature"))?;
        let controllers = entry
            .controller_set
            .iter()
            .flat_map(|set| set.keys().iter())
            .filter(|key| match key {
                rtk_proto::KeyMaterial::Ed25519(_) => true,
                rtk_proto::KeyMaterial::Passkey { .. } => key.id().is_ok_and(|id| {
                    entry
                        .touch_controller(confirmed.device, id, self.now())
                        .is_some()
                }),
                _ => false,
            })
            .cloned()
            .collect();
        Ok(DecidingDevice {
            controllers,
            kind: named.kind,
            controller_set: entry.controller_set.clone(),
            settled: named.settled,
        })
    }

    pub(crate) async fn certified_recipient(
        &self,
        recipient: &CustodianRecipient,
        evidence: &KeyEvidence,
        allow_partner: bool,
    ) -> Result<(NamedDevice, rtk_crypto::X25519Public)> {
        // Only another recipient can be vouched for by a partner. The
        // certifier, confirming devices and own copies always use home pins.
        let org = evidence.authority.org;
        let named = if allow_partner
            && let Some(partners) = self.inner.partners.get()
            && org != partners.home
        {
            let (_, pins) = partners
                .listed
                .iter()
                .find(|(_, pins)| pins.root.org() == org)
                .ok_or(Outcome::NotAdmitted)?;
            self.checked_device(recipient.principal, evidence, pins, Some(org))
                .await?
        } else {
            self.named_device(recipient.principal, evidence).await?
        };
        let current = named
            .custodian
            .as_ref()
            .ok_or_else(|| Error::from(Outcome::PolicyInputStale))?
            .statement
            .custodian_key;
        if current != recipient.custodian_key && !evidence.lookup.entry.attributes.iter().any(|attribute| {
            matches!(attribute, rtk_kt::KtAttribute::CustodianConformance {custodian_key, earlier,..} if *custodian_key == current && earlier.contains(&recipient.custodian_key))
        }) {
            return Err(Outcome::PolicyInputStale.into());
        }
        match named.kind {
            None => {
                return Err(Error::new(
                    Outcome::PolicyInputStale,
                    "a recipient needs its role certified",
                ));
            }
            Some(rtk_proto::PrincipalKind::Service) => {
                return Err(Outcome::UnsupportedForRecipient.into());
            }
            _ => {}
        }
        if named.device != recipient.device {
            return Err(Error::policy("different recipient device"));
        }
        Ok((named, current))
    }

    /// Check that `recipient` is what its principal's device certifies as its custodian now.
    pub(crate) async fn named_recipient(
        &self,
        recipient: &CustodianRecipient,
        policy: &rtk_secrets::policy::UsePolicy,
        space: rtk_types::SpaceId,
        sender: rtk_types::PrincipalId,
        evidence: &[KeyEvidence],
    ) -> Result<rtk_crypto::X25519Public> {
        let evidence = evidence
            .iter()
            .find(|evidence| {
                let named = &evidence.named.statement;
                named.principal == recipient.principal
                    && named.device == recipient.device
                    && named.custodian.is_some()
            })
            .ok_or_else(|| {
                Error::new(
                    Outcome::PolicyInputStale,
                    "no evidence for a recipient custodian's key",
                )
            })?;
        let (named, current) = self
            .certified_recipient(
                recipient,
                evidence,
                recipient.principal != sender && recipient.principal != policy.creator,
            )
            .await?;
        if recipient.principal != policy.creator {
            self.check_named_floor(policy, &named)?;
            let missing = || {
                Error::new(
                    Outcome::PolicyInputStale,
                    "the recipient's current consent is missing",
                )
            };
            let acceptance = evidence.acceptance.as_ref().ok_or_else(missing)?;
            let proof = acceptance
                .verify(&named.key)
                .map_err(|_| Error::from(Outcome::DeclinedByRecipientPolicy))?;
            if !proof
                .at
                .is_fresh(self.now(), self.inner.bounds.consent_freshness())
            {
                return Err(missing());
            }
            let expected = if policy.carry_key.is_some() {
                rtk_proto::secret_scope(policy.handle, policy.generation)?
            } else {
                space
            };
            if proof.sender != sender
                || proof.custodian_key != Some(recipient.custodian_key)
                || proof.recipient != recipient.principal
                || proof.device != recipient.device
                || proof.creator != policy.creator
                || proof.handle != policy.handle
                || proof.generation != policy.generation
                || proof.space != expected
                || !proof
                    .uses
                    .iter()
                    .map(|(name, class)| (name, *class))
                    .eq(policy
                        .uses
                        .iter()
                        .map(|clause| (&clause.name, clause.class)))
            {
                return Err(Outcome::DeclinedByRecipientPolicy.into());
            }
        }
        Ok(current)
    }
}

impl Custodian {
    /// The certified class is an upper bound. The receiver checks its actual
    /// path and execution class again before opening and using the envelope.
    pub(crate) fn check_named_floor(
        &self,
        policy: &rtk_secrets::policy::UsePolicy,
        named: &NamedDevice,
    ) -> Result<()> {
        use rtk_secrets::custody::{ClassBasis, Custody, check_s2};
        let certificate = named.custodian.as_ref().ok_or(Outcome::PolicyInputStale)?;
        check_s2(
            policy,
            &self.observed_capabilities(policy),
            named.kind == Some(rtk_proto::PrincipalKind::Agent),
            rtk_types::EnforcementClass::X1,
            Custody {
                class: certificate.statement.custodian_class,
                basis: ClassBasis::Declared,
            },
        )?;
        Ok(())
    }
}
