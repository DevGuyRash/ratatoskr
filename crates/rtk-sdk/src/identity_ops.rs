//! Public identity reads and value-free, operation-bound ceremony preparation (§4, §20.1).
use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError, TypedDecision};
use rtk_proto::{CeremonyClass, DeviceCertificate, Signed};
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};

/// Whom the log gives a handle among the members of a space, as [`Endpoint::members_named`] finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedMembers {
    /// More than one is a fault of whoever keeps the names.
    pub holders: Vec<PrincipalId>,
    /// Whether what is held of every member is fresh, and as new as the log is known to be. It does not
    /// depend on the handle.
    pub complete: bool,
}

/// The removal of an own device as this device signed it, by device.
pub(crate) const PENDING_REMOVAL: &str = "pending-device-removal";
/// The broker's revocation of an own device that this device removed, by device. Its signed removal
/// is applied here, and queued for the principal's journal, in the same transaction.
const REMOVED: &str = "device-revocation";
/// How long after it was signed an identity authority takes a removal, with time to get there.
const REMOVAL_TAKEN: DurationMs = DurationMs::from_mins(55);

/// An identity decision contains exactly the requested target, never a recovery code or key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum IdentityDecision {
    /// Admit the device that answered this device's link invitation (§4.3). The short
    /// authenticated string both devices show is part of the rendering.
    LinkDevice {
        invitation: rtk_identity::LinkInvitation,
        offer: Signed<rtk_identity::LinkOffer>,
    },
    /// Rotate the key of this device (§4.5): only the device holding the key signs over its
    /// replacement.
    RotateDevice { device: DeviceId },
    /// Remove a device of this principal (§4.6, §4.7), where one of its devices decides.
    RemoveDevice { device: DeviceId },
    /// As the org's identity authority, expel another member for good (§4.7), and with it the
    /// `agents` that came in through it.
    Expel {
        member: PrincipalId,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        agents: Vec<PrincipalId>,
        /// Only the agents go: whoever added them has recovered its own identity.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stays: bool,
    },
    /// As the org's identity authority, end the probation of members (§13.3).
    EndProbation { members: Vec<PrincipalId> },
    /// Replace lost devices of this principal with a device this device admitted (§4.6, first
    /// loss case): the lost devices are removed and the replacement is announced in an
    /// objection window.
    Recover {
        principal: PrincipalId,
        lost_devices: Vec<DeviceId>,
    },
    BindKey {
        statement: Box<rtk_proto::SignedControllerStatement>,
        evidence: rtk_identity::BindingEvidence,
    },
    RevokeKey {
        principal: PrincipalId,
        key: rtk_proto::ControllerKeyId,
        proof: rtk_identity::BindingRevocationProof,
    },
    /// Say that these entries, which key transparency lists under this principal and this device
    /// did not add, are the principal's own (§7.6).
    AcceptAlerts { alerts: Vec<rtk_kt::MonitorAlert> },
    /// Awareness of the journaled re-issue. It confers no authority (§20.1).
    AcknowledgeReissue {
        principal: PrincipalId,
        org: rtk_types::OrgId,
        digest: [u8; 32],
        replacement: Option<PrincipalId>,
    },
}

impl IdentityDecision {
    pub(crate) fn class(&self) -> CeremonyClass {
        match self {
            Self::LinkDevice { .. }
            | Self::RotateDevice { .. }
            | Self::AcceptAlerts { .. }
            | Self::RemoveDevice { .. }
            | Self::Expel { .. }
            | Self::EndProbation { .. } => CeremonyClass::DeviceLinking,
            Self::Recover { .. } => CeremonyClass::AcknowledgeRecovery,
            Self::AcknowledgeReissue { .. } => CeremonyClass::AcknowledgeReissue,
            Self::BindKey { .. } | Self::RevokeKey { .. } => CeremonyClass::ExternalKeyBinding,
        }
    }

    pub(crate) fn render(&self, owner: PrincipalId, expiry: Timestamp) -> Result<String> {
        Ok(match self {
            Self::LinkDevice { invitation, offer } => format!(
                "Admit device {} ({}) to principal {owner}, approved by device {}. The new device shows the code {}; confirm only if it is exactly the code shown here. The device is announced in every space the principal belongs to, with the device that approved it, and recorded in key transparency.\n",
                offer.statement.device,
                match offer.statement.client_class {
                    rtk_types::ClientClass::Native =>
                        "native, confirm only for an installed client",
                    rtk_types::ClientClass::HostTrusting =>
                        "host-trusting browser, its host can read sealed content",
                },
                invitation.approving_device,
                rtk_identity::link_comparison(invitation, &offer.statement),
            ),
            Self::RotateDevice { device } => format!(
                "Rotate the key of device {device} of principal {owner}. Its current key signs the new one, which replaces it in every space the device belongs to and in key transparency. Members see the rotation: the old key's signature proves the same holder, not that the rotation is legitimate.\n"
            ),
            Self::RemoveDevice { device } => {
                rtk_identity::render_device_removal(owner, *device, expiry)
            }
            Self::Expel {
                member,
                agents,
                stays,
            } => {
                let ids: Vec<_> = agents.iter().map(ToString::to_string).collect();
                let whom = match (stays, ids.is_empty()) {
                    (_, true) => member.to_string(),
                    (true, _) => format!("the agents that came in through {member}, which stays"),
                    (false, _) => format!("{member} and the agents that came in through it"),
                };
                let list = if ids.is_empty() {
                    String::new()
                } else {
                    format!("Agents: {}.\n", ids.join(", "))
                };
                format!(
                    "Expel {whom} from the organization that {owner} runs. The server takes nothing from whoever is expelled and gives them nothing any more, and they leave every space. This cannot be taken back: to return, they enroll with a new invitation, as somebody new.\n{list}"
                )
            }
            Self::EndProbation { members } => {
                let ids: Vec<_> = members.iter().map(ToString::to_string).collect();
                format!(
                    "End the probation of {} in the organization that {owner} runs. They came in through an invitation link or were added by somebody who did. From then on they may give secrets to people of other organizations and introduce themselves to them, wake several members at once, be listed and attach bridges, at the usual limits. This cannot be taken back short of expelling them, so check first that each of them is who you think.\n",
                    ids.join(", ")
                )
            }
            Self::Recover {
                principal,
                lost_devices,
            } => format!(
                "Recover principal {principal}. Lost devices to revoke: {}. The recovery code is a bearer secret and must be entered only on the separated recovery channel. Recovery preserves the principal and does not authorize replay of completed effects.\n",
                lost_devices
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::BindKey { statement, .. } => {
                let rtk_proto::ControllerStatementBody::RoleBinding(binding) =
                    &statement.statement.body
                else {
                    return Err(Outcome::Malformed.into());
                };
                format!(
                    "Bind external key {:?} as {:?} for principal {owner}, valid from {} until {} milliseconds since the epoch. The external key and controller set must both sign the binding, which takes effect only when recorded in fresh key transparency. An OpenPGP identity attestation shares its public certificate and user IDs when joining a space that requires its certifier.\n",
                    binding.key.id()?,
                    binding.role,
                    binding.validity_start.as_millis(),
                    binding.expiry.as_millis()
                )
            }
            Self::AcknowledgeReissue {
                principal,
                org,
                digest,
                replacement,
            } => {
                let event = crate::proposal_id(digest);
                let next = replacement
                    .map(|id| format!(" The replacement principal is {id}."))
                    .unwrap_or_default();
                format!(
                    "{principal}'s identity was re-issued by {org}. There is no cryptographic continuity.{next}\nAcknowledge event {event} here? This records that you saw it. It neither authorizes the re-issue nor waives an objection. No space is reopened.\n"
                )
            }
            Self::AcceptAlerts { alerts } => {
                let mut text = format!(
                    "Accept as added by principal {owner} what key transparency or its identity journal lists for it and this device did not add. If you did not add an entry yourself, do not confirm: somebody else may be acting as you.\n"
                );
                for alert in alerts {
                    text.push_str(&crate::transparency::describe_alert(alert));
                    text.push('\n');
                }
                text
            }
            Self::RevokeKey { principal, key, .. } => format!(
                "Revoke key {key:?} for principal {principal} in its exact authority scope. Future controller statements using this binding are refused; already performed effects cannot be undone.\n"
            ),
        })
    }
}

/// Whether `removal`, which this device made, counts for nobody because the journal had this device's
/// next key first (§4.5), so that it has to be made again with that key: `facts` still have the device.
fn does_not_count(
    ctx: &Ctx<'_>,
    facts: &crate::PrincipalFacts,
    removal: &Signed<rtk_identity::DeviceSetRemoval>,
) -> bool {
    let device = removal.statement.device;
    let mut chain = facts.chain.iter();
    let mut removals = facts.removals.iter();
    removal.verify(&ctx.inner.keys().verifying_key()).is_err()
        && chain.any(|held| held.certificate.statement.device == device)
        && !removals.any(|held| held.removal.statement.device == device)
}

impl Endpoint {
    /// Journal the authority's device revocation at the connected broker, ending sessions,
    /// fencing claims and revoking custody before MLS removal completes (§4.7).
    pub async fn publish_device_revocation(
        &self,
        client: &crate::BrokerClient,
        record: &rtk_identity::RevocationRecord,
    ) -> Result<rtk_broker::wire::AuthorityAck> {
        const WAIT: std::time::Duration = std::time::Duration::from_secs(20);
        let revocation = rtk_broker::wire::RevokeSubmit {
            id: record.id,
            target: record.target.clone(),
            compromised_since: record.compromised_since,
            requested_at: record.sequenced_at,
        };
        let rtk_proto::RevocationTarget::Device { device, .. } = record.target else {
            return client.request(&revocation, WAIT).await;
        };
        let decided = self
            .run(move |ctx| {
                let key = device.as_bytes();
                Ok(rtk_broker::wire::DecidedRemoval {
                    revocation,
                    ground: ctx.tx.get(crate::identity_confirm::REMOVAL_DECIDED, key)?,
                    removal: ctx.tx.get(PENDING_REMOVAL, key)?,
                })
            })
            .await?;
        client.request(&decided, WAIT).await
    }
    /// Private, keystore-sealed KT seeds for the embedded local identity authority.
    pub async fn local_authority_seeds(
        &self,
    ) -> Result<(zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>)> {
        self.run(|ctx| {
            let key = b"local-authority-seeds";
            let principal = ctx.principal()?;
            let bytes = match ctx
                .tx
                .get::<crate::keys::SealedLocal>(crate::store::kind::SINGLETON, key)?
            {
                Some(sealed) => crate::keys::open_local(
                    ctx.inner.keystore.as_ref(),
                    &sealed,
                    key,
                    principal.as_bytes(),
                )?,
                None => {
                    let mut bytes = zeroize::Zeroizing::new(vec![0; 64]);
                    ctx.rng.fill_bytes(&mut bytes);
                    let sealed = crate::keys::seal_local(
                        ctx.inner.keystore.as_ref(),
                        ctx.rng,
                        key,
                        principal.as_bytes(),
                        &bytes,
                    )?;
                    ctx.tx.put(crate::store::kind::SINGLETON, key, &sealed)?;
                    bytes
                }
            };
            if bytes.len() != 64 {
                return Err(crate::store::corrupt("local authority seeds"));
            }
            let mut vrf = zeroize::Zeroizing::new([0; 32]);
            let mut log = zeroize::Zeroizing::new([0; 32]);
            vrf.copy_from_slice(&bytes[..32]);
            log.copy_from_slice(&bytes[32..]);
            Ok((vrf, log))
        })
        .await
    }

    /// Whether removing `device` is for a person to decide (§4.6): where some device of this
    /// principal decides, and always for the one its controllers are on. An agent could
    /// otherwise remove the only device that decides about it. A removal the person confirmed
    /// waits for nothing any more, so one that was cut off is finished by asking again.
    pub async fn removal_needs_decision(&self, device: DeviceId) -> Result<bool> {
        self.run(move |ctx| {
            let key = device.as_bytes();
            let store = crate::identity_confirm::REMOVAL_DECIDED;
            if let Some(ground) = ctx.tx.get::<rtk_broker::wire::RemovalGround>(store, key)? {
                if !matches!(ground, rtk_broker::wire::RemovalGround::Confirmed { expiry, .. } if ctx.now >= expiry) {
                    return Ok(false);
                }
                rtk_env::log::note!(Refused, rtk_env::log::Step::Deadline, "device removal needs a new confirmation after expiry", device);
                ctx.tx.delete(store, key)?;
            }
            let principal = ctx.principal()?;
            let Some(set) = crate::identity_journal::state_of(ctx, principal)?.controller_set
            else {
                return Ok(false);
            };
            let (records, active) = crate::identity_journal::custody(ctx, principal)?;
            Ok(records.holds_controllers(device, &set)
                || active
                    .iter()
                    .any(|other| records.decides(*other, &set, &active)))
        })
        .await
    }

    /// Whether somebody confirmed that `member` is expelled. What was confirmed and then cut off is
    /// finished by asking again.
    pub async fn expulsion_decided(&self, member: PrincipalId) -> Result<bool> {
        self.run(move |ctx| {
            ctx.tx.exists(
                crate::identity_confirm::EXPULSION_DECIDED,
                member.as_bytes(),
            )
        })
        .await
    }

    /// Note that `member` is being expelled, until [`Self::close_expulsion`]: one that is cut off in
    /// between is among the [`Self::unfinished_expulsions`].
    pub async fn open_expulsion(&self, member: PrincipalId) -> Result<()> {
        self.run(move |ctx| {
            ctx.tx.put(
                crate::identity_confirm::EXPULSION_OPEN,
                member.as_bytes(),
                &ctx.now,
            )
        })
        .await
    }

    /// The expulsion of `member` is finished, or was refused.
    pub async fn close_expulsion(&self, member: PrincipalId) -> Result<()> {
        self.run(move |ctx| {
            ctx.tx
                .delete(crate::identity_confirm::EXPULSION_OPEN, member.as_bytes())
        })
        .await
    }

    /// The members whose expulsion was decided here and then cut off, possibly
    /// after the broker had already accepted it (§4.7).
    pub async fn unfinished_expulsions(&self) -> Result<Vec<PrincipalId>> {
        self.run(|ctx| {
            ctx.tx
                .scan::<Timestamp>(crate::identity_confirm::EXPULSION_OPEN, &[])?
                .into_iter()
                .map(|(key, _)| {
                    <[u8; 16]>::try_from(key.as_slice())
                        .map(PrincipalId::from_bytes)
                        .map_err(|_| crate::store::corrupt("expulsion"))
                })
                .collect()
        })
        .await
    }

    /// The administrator of the installed service this endpoint serves removes `device`: the word
    /// of whoever installed it stands for the confirmation (§17.5).
    pub async fn removal_decided_by_administrator(&self, device: DeviceId) -> Result<()> {
        self.run(move |ctx| {
            ctx.tx.put(
                crate::identity_confirm::REMOVAL_DECIDED,
                device.as_bytes(),
                &rtk_broker::wire::RemovalGround::Administrator,
            )
        })
        .await
    }

    /// A surviving device signs the exact self-principal removal. Removing this signing
    /// device requires the recovery-signer route (§4.3 rule 13).
    pub async fn sign_device_removal(
        &self,
        device: DeviceId,
    ) -> Result<Signed<rtk_identity::DeviceSetRemoval>> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let ground = ctx.tx.get::<rtk_identity::RemovalGround>(
                crate::identity_confirm::REMOVAL_DECIDED,
                device.as_bytes(),
            )?;
            let mut begun = false;
            if let Some(removal) = ctx
                .tx
                .get::<Signed<rtk_identity::DeviceSetRemoval>>(PENDING_REMOVAL, device.as_bytes())?
            {
                if removal.statement.principal != principal {
                    return Err(Outcome::PolicyDenied.into());
                }
                // One that waited while the history went on is signed anew, dated after it. So is one
                // that was cut off longer ago than an identity authority takes, or before this
                // device's key was rotated.
                let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotFound)?;
                let applied = facts
                    .removals
                    .iter()
                    .any(|held| held.removal.statement.device == device);
                let at = removal.statement.removed_at;
                let done = ctx.tx.exists(REMOVED, device.as_bytes())?
                    && !does_not_count(ctx, &facts, &removal);
                if done
                    || (removal.statement.ground == ground
                        && ctx.now.saturating_since(at) < REMOVAL_TAKEN
                        && removal.verify(&ctx.inner.keys().verifying_key()).is_ok()
                        && (applied || at >= facts.next_change_at(Timestamp::from_millis(0))))
                {
                    return Ok(removal);
                }
                begun = applied;
            }
            if device == ctx.inner.device
                || crate::facts::principal_of(ctx.tx, device)? != Some(principal)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotFound)?;
            if !begun
                && !facts
                    .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
                    .active_devices()
                    .any(|id| id == device)
            {
                return Err(Outcome::NotFound.into());
            }
            let removal = Signed::sign(
                rtk_identity::DeviceSetRemoval {
                    ground,
                    principal,
                    device,
                    removed_at: facts.next_change_at(ctx.now),
                },
                ctx.inner.keys().signing(),
            )?;
            ctx.tx.put(PENDING_REMOVAL, device.as_bytes(), &removal)?;
            Ok(removal)
        })
        .await
    }

    /// The removals of own devices that were decided or signed here and then cut off, before the
    /// broker's revocation was recorded here. Until they are finished, the revocation may stand
    /// without the signed removal that the other members need (§4.7). So does one that was signed with
    /// this device's key before, behind whose next key it counts for nobody.
    pub async fn unfinished_removals(&self) -> Result<Vec<DeviceId>> {
        self.run(|ctx| {
            let removals = ctx
                .tx
                .scan::<Signed<rtk_identity::DeviceSetRemoval>>(PENDING_REMOVAL, &[])?;
            let mut unfinished = std::collections::BTreeSet::new();
            if let Some(facts) = crate::facts::load(ctx.tx, ctx.principal()?)? {
                let made = removals.iter().map(|(_, removal)| removal);
                let void = made.filter(|removal| does_not_count(ctx, &facts, removal));
                unfinished.extend(void.map(|removal| removal.statement.device));
            }
            let signed = removals.into_iter().map(|(key, _)| key);
            let decided = ctx
                .tx
                .scan::<rtk_broker::wire::RemovalGround>(
                    crate::identity_confirm::REMOVAL_DECIDED,
                    &[],
                )?
                .into_iter()
                .map(|(key, _)| key);
            for key in signed.chain(decided) {
                if !ctx.tx.exists(REMOVED, &key)? {
                    let device = <[u8; 16]>::try_from(key.as_slice())
                        .map_err(|_| crate::store::corrupt("device removal"))?;
                    unfinished.insert(DeviceId::from_bytes(device));
                }
            }
            Ok(unfinished.into_iter().collect())
        })
        .await
    }

    /// Forget a removal that was refused, so that nothing carries it out later, when nobody asks for
    /// it any more. One that the broker took stays.
    pub async fn abandon_device_removal(&self, device: DeviceId) -> Result<()> {
        self.run(move |ctx| {
            let key = device.as_bytes();
            if ctx.tx.exists(REMOVED, key)? {
                return Ok(());
            }
            ctx.tx.delete(PENDING_REMOVAL, key)?;
            ctx.tx.delete(crate::identity_confirm::REMOVAL_DECIDED, key)
        })
        .await
    }

    /// Where the journal stood with the revocation of `device`, once this endpoint applied it.
    pub async fn removal_position(&self, device: DeviceId) -> Result<Option<rtk_types::Seq>> {
        self.run(move |ctx| {
            let record: Option<rtk_identity::RevocationRecord> =
                ctx.tx.get(REMOVED, device.as_bytes())?;
            Ok(record.and_then(|record| record.journal_position))
        })
        .await
    }
    /// Apply an authority-committed removal before any further endpoint action.
    pub async fn apply_device_removal(
        &self,
        removal: Signed<rtk_identity::DeviceSetRemoval>,
        record: rtk_identity::RevocationRecord,
    ) -> Result<Vec<rtk_types::SpaceId>> {
        self.run_changed(move |ctx| {
            let principal = ctx.principal()?;
            let device = removal.statement.device;
            if record.target != (rtk_proto::RevocationTarget::Device { principal, device })
                || record.journal_position.is_none()
                || removal.statement.principal != principal
            {
                return Err(Outcome::PolicyDenied.into());
            }
            rtk_identity::revocation_effects(&record)?;
            removal.verify(&ctx.inner.keys().verifying_key())?;
            let mut facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotFound)?;
            if !facts
                .removals
                .iter()
                .any(|old| old.removal.statement.device == device)
            {
                facts.removals.push(crate::facts::DeviceRemoval {
                    after_certificates: facts.chain.len(),
                    removal: removal.clone(),
                    signer: ctx.inner.keys().verifying_key(),
                    signed_after: None,
                });
                facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
                ctx.tx
                    .put(crate::store::kind::PEER, principal.as_bytes(), &facts)?;
                crate::identity_journal::journal_device_set(
                    ctx,
                    rtk_identity::DeviceSetChange::Removed {
                        removal,
                        signer: ctx.inner.keys().verifying_key(),
                    },
                )?;
            }
            ctx.tx.put(REMOVED, device.as_bytes(), &record)?;
            let mut spaces = Vec::new();
            for space in crate::space::all(ctx.tx)? {
                if space.is_operational()
                    && crate::space::roster(ctx, space.space)?
                        .iter()
                        .any(|member| member.device == device)
                {
                    spaces.push(space.space);
                }
            }
            Ok(spaces)
        })
        .await
    }
    /// Persist a local API credential sealed to this endpoint's keystore. It never enters a
    /// serializable plaintext record, and copying the database cannot open it.
    pub async fn store_local_api_credential(
        &self,
        authorization: Option<zeroize::Zeroizing<String>>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let key = b"local-api-credential";
            match authorization {
                Some(value) if value.len() <= 128 => {
                    let principal = ctx.principal()?;
                    let sealed = crate::keys::seal_local(
                        ctx.inner.keystore.as_ref(),
                        ctx.rng,
                        key,
                        principal.as_bytes(),
                        value.as_bytes(),
                    )?;
                    ctx.tx.put(crate::store::kind::SINGLETON, key, &sealed)
                }
                Some(_) => Err(Outcome::Malformed.into()),
                None => ctx.tx.delete(crate::store::kind::SINGLETON, key),
            }
        })
        .await
    }

    /// Open the private credential only at the local IPC authentication boundary.
    pub async fn local_api_credential(&self) -> Result<Option<zeroize::Zeroizing<String>>> {
        self.run(move |ctx| {
            let key = b"local-api-credential";
            let Some(sealed) = ctx
                .tx
                .get::<crate::keys::SealedLocal>(crate::store::kind::SINGLETON, key)?
            else {
                return Ok(None);
            };
            let value = crate::keys::open_local(
                ctx.inner.keystore.as_ref(),
                &sealed,
                key,
                ctx.principal()?.as_bytes(),
            )?;
            let text = std::str::from_utf8(&value)
                .map_err(|_| crate::store::undecodable("local API credential"))?;
            Ok(Some(zeroize::Zeroizing::new(text.to_owned())))
        })
        .await
    }
    /// The local applied controller set, or the latest witnessed set for an exact known peer.
    pub async fn principal_controller_set(
        &self,
        principal: PrincipalId,
    ) -> Result<rtk_proto::ControllerSet> {
        self.run(move |ctx| {
            if principal == ctx.principal()? {
                return crate::governance::current_controller_set(ctx);
            }
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let proof = facts
                .kt
                .iter()
                .filter(|proof| {
                    proof.lookup.identifier == rtk_kt::LookupIdentifier::Principal(principal)
                })
                .max_by_key(|proof| proof.lookup.head.size)
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            let org = facts.credential.statement.org;
            let log = crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?;
            let trust = &log.kt;
            let freshness = rtk_kt::evaluate_freshness(
                &proof.checkpoint,
                None,
                &[],
                &trust.witnesses,
                ctx.now,
                ctx.bounds()?.kt_max_staleness(),
                &trust.origin,
                &trust.log_key,
            )?;
            if freshness.require_fresh(ctx.now)?.head() != &proof.lookup.head {
                return Err(Outcome::PolicyInputStale.into());
            }
            let entry = rtk_kt::verify_lookup(&proof.lookup, trust.vrf)?;
            entry
                .controller_set
                .clone()
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// Authenticated public identity facts for replication between endpoints.
    pub async fn identity_facts(&self, principal: PrincipalId) -> Result<crate::PrincipalFacts> {
        self.run(move |ctx| {
            crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// Resolve a handle from authenticated, current identity facts. Missing home-KT evidence
    /// is stale input, not an authoritative negative lookup (§13.9).
    pub async fn resolve_known_handle(&self, raw: String) -> Result<PrincipalId> {
        let handle = rtk_identity::normalize_handle(&raw)?;
        self.run(move |ctx| {
            for (_, facts) in ctx.tx.scan::<crate::PrincipalFacts>(crate::store::kind::PEER, &[])? {
                let org = facts.credential.statement.org;
                // Somebody of an org that is trusted no longer, or whose log contradicted itself,
                // stands in nobody else's way.
                let trusted = crate::partner::log_of(ctx.tx, &ctx.inner.trust, org);
                let Ok(log) = crate::receive::verdict(trusted)? else { continue; };
                let root = crate::trust::root(ctx, org)?;
                if root.namespace() != Some(handle.org.as_str()) { continue; }
                let canonical = handle.as_str();
                let proof = facts.kt.iter().filter(|proof| {
                    matches!(&proof.lookup.identifier, rtk_kt::LookupIdentifier::Handle(name) if name == &canonical)
                }).max_by_key(|proof| proof.lookup.head.size);
                let Some(proof) = proof else { continue };
                // A fresh lookup of another name or of the principal can already
                // show this retirement. Never address the old name on older evidence.
                if facts.kt.iter().any(|other| {
                    other.lookup.head.size > proof.lookup.head.size
                        && other.lookup.entry.attributes.iter().any(|attribute| {
                            matches!(attribute, rtk_kt::KtAttribute::Handle(binding)
                                if binding.handle == canonical && binding.principal == facts.principal()
                                    && binding.status == rtk_kt::HandleStatus::Retired)
                        })
                }) {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let entry = log.lookup_entry(ctx, proof)?;
                if entry.principal != facts.principal() || facts.credential.statement.expiry <= ctx.now { return Err(Outcome::PolicyInputStale.into()); }
                return Ok(entry.principal);
            }
            Err(Outcome::TargetUnavailable.into())
        })
        .await
    }
    /// The other members of `space` that the log gives the handle `raw` now (§13.9), as far as this
    /// endpoint knows without asking: by the newest lookup of each, where that is fresh, in the names
    /// of the member's own org. [`keep_member_lookups`](Self::keep_member_lookups) keeps them so.
    pub async fn members_named(
        &self,
        space: rtk_types::SpaceId,
        raw: String,
    ) -> Result<NamedMembers> {
        let handle = rtk_identity::normalize_handle(&raw)?;
        self.run(move |ctx| {
            let me = ctx.principal()?;
            let members: std::collections::BTreeSet<_> = crate::space::roster(ctx, space)?
                .into_iter()
                .map(|member| member.principal)
                .filter(|member| *member != me)
                .collect();
            let mut named = NamedMembers {
                holders: Vec::new(),
                complete: true,
            };
            for member in members {
                let Some(facts) = crate::facts::load(ctx.tx, member)? else {
                    named.complete = false;
                    continue;
                };
                let trust = &ctx.inner.trust;
                let org = facts.credential.statement.org;
                // Whether enough is known of the member, and whether the handle is theirs.
                let judge = || {
                    // Somebody of an org that is trusted no longer has no name here.
                    let log = crate::partner::log_of(ctx.tx, trust, org);
                    let Ok(log) = crate::receive::verdict(log)? else {
                        return Ok((true, false));
                    };
                    if facts.credential.statement.expiry <= ctx.now {
                        return Ok((true, false));
                    }
                    facts.device_set_with_trust(ctx.tx, ctx.now, trust)?;
                    let fresh = facts.log_recent(ctx.tx, ctx.now, trust)?;
                    let Some(proof) = facts.newest_lookup().filter(|_| fresh) else {
                        return Ok((false, false));
                    };
                    let entry = rtk_kt::verify_lookup(&proof.lookup, log.kt.vrf)?;
                    let holds = crate::trust::root(ctx, org)?.namespace()
                        == Some(handle.org.as_str())
                        && entry.principal == member
                        && facts.names_count(ctx.tx, ctx.now, trust)?
                        && crate::facts::handles_of(entry).any(|name| name == handle.as_str());
                    Ok((facts.log_seen(ctx.tx, trust)?, holds))
                };
                // One that cannot be checked says nothing of this member, and nothing of the others.
                let (known, holds) = crate::receive::verdict(judge())?.unwrap_or((false, false));
                named.complete &= known;
                if holds {
                    named.holders.push(member);
                }
            }
            Ok(named)
        })
        .await
    }
    /// Resolve an exact authenticated device certificate from the facts held by this endpoint.
    pub async fn identity_certificate(
        &self,
        device: DeviceId,
    ) -> Result<Signed<DeviceCertificate>> {
        self.run(move |ctx| {
            let principal = crate::facts::principal_of(ctx.tx, device)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if !facts
                .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
                .active_devices()
                .any(|id| id == device)
            {
                return Err(Outcome::NotFound.into());
            }
            facts
                .chain
                .into_iter()
                .find(|entry| entry.certificate.statement.device == device)
                .map(|entry| entry.certificate)
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// Return authenticated certificates, including the complete device set already held here.
    /// Unknown principals have the same result as principals whose facts are not visible.
    pub async fn identity_devices(
        &self,
        principal: PrincipalId,
    ) -> Result<Vec<Signed<DeviceCertificate>>> {
        self.run(move |ctx| {
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let active: std::collections::BTreeSet<_> = set.active_devices().collect();
            Ok(facts
                .chain
                .into_iter()
                .filter(|entry| active.contains(&entry.certificate.statement.device))
                .map(|entry| entry.certificate)
                .collect())
        })
        .await
    }

    /// Prepare a real proposal for a machine caller. This never performs the mutation or
    /// creates a recovery signer as a side effect of a different identity operation.
    pub async fn prepare_identity_decision(
        &self,
        decision: IdentityDecision,
    ) -> Result<ProposalId> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let authorized = match &decision {
                // A link is proposed from the offer that answered this device's invitation.
                IdentityDecision::LinkDevice { .. }
                | IdentityDecision::AcknowledgeReissue { .. } => false,
                IdentityDecision::Recover {
                    principal: target,
                    lost_devices,
                } => {
                    if lost_devices.len() > 64 {
                        return Err(Outcome::Malformed.into());
                    }
                    let mut all = *target == principal;
                    for device in lost_devices {
                        all &= crate::facts::principal_of(ctx.tx, *device)? == Some(principal);
                    }
                    all
                }
                IdentityDecision::RemoveDevice { device } => {
                    *device != ctx.inner.device
                        && crate::facts::principal_of(ctx.tx, *device)? == Some(principal)
                }
                IdentityDecision::Expel {
                    member,
                    agents,
                    stays,
                } => {
                    if *stays && agents.is_empty() {
                        return Err(Outcome::NotFound.into());
                    }
                    for who in std::iter::once(member).chain(agents) {
                        if crate::facts::load(ctx.tx, *who)?.is_none()
                            && ctx
                                .tx
                                .get::<PrincipalId>(crate::resumption::UNMET, who.as_bytes())?
                                .is_none()
                        {
                            return Err(Outcome::NotFound.into());
                        }
                    }
                    (*stays || *member != principal) && !agents.contains(&principal)
                }
                IdentityDecision::EndProbation { members } => {
                    let mut may = !members.is_empty();
                    for who in members {
                        may &= crate::probation::may_end(ctx, *who)?;
                    }
                    may
                }
                IdentityDecision::RotateDevice { device } => {
                    *device == ctx.inner.device
                        && crate::facts::principal_of(ctx.tx, *device)? == Some(principal)
                }
                IdentityDecision::BindKey { statement, .. } => {
                    statement.statement.principal == principal
                        && matches!(
                            statement.statement.body,
                            rtk_proto::ControllerStatementBody::RoleBinding(_)
                        )
                }
                IdentityDecision::RevokeKey {
                    principal: target,
                    key,
                    ..
                } => *target == principal && crate::identity_bindings::is_bound(ctx, *key)?,
                IdentityDecision::AcceptAlerts { alerts } => {
                    let raised = crate::transparency::raised(ctx.tx)?;
                    if alerts.is_empty() || alerts.iter().any(|alert| !raised.contains(alert)) {
                        return Err(Outcome::NotFound.into());
                    }
                    true
                }
            };
            if !authorized {
                return Err(Outcome::PolicyDenied.into());
            }
            let proposal = crate::ceremony::proposal(
                principal,
                &TypedDecision::Identity(decision),
                ctx.now,
                ctx.now.saturating_add(DurationMs::from_days(1)),
            )?;
            crate::ceremony::keep(ctx.tx, &proposal)?;
            Ok(proposal.id)
        })
        .await
    }
}

/// Status of the local acknowledgment of a specific re-issue (§20.1).
pub enum ReissueAcknowledgment {
    Pending(ProposalId),
    Seen(Timestamp),
}

pub(crate) const REISSUE_SEEN: &str = "reissue-seen";

pub(crate) fn reissue_decision(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    id: ProposalId,
) -> Result<IdentityDecision> {
    use rtk_identity::{RecoveryEventKind, RecoveryState};
    for record in crate::identity_journal::state_of(ctx, principal)?.recoveries {
        let Some(event) = record.event else { continue };
        if event.kind != RecoveryEventKind::IdentityReissued
            || !matches!(
                record.state,
                RecoveryState::WindowOpen { .. } | RecoveryState::Applied { .. }
            )
        {
            continue;
        }
        let digest = event.digest()?;
        if crate::proposal_id(&digest) == id {
            let org = event.org.ok_or(Outcome::NotFound)?;
            return Ok(IdentityDecision::AcknowledgeReissue {
                principal,
                org,
                digest,
                replacement: record
                    .announcement
                    .statement
                    .replacement
                    .map(|nonce| rtk_proto::PrincipalCredential::id_for_home(org, nonce)),
            });
        }
    }
    Err(Outcome::NotFound.into())
}

impl Endpoint {
    /// Ask to acknowledge the re-issue named by its objection ID or read the
    /// confirmed acknowledgment. The proposal is separate from the veto target.
    pub async fn acknowledge_reissue(
        &self,
        principal: PrincipalId,
        event: ProposalId,
    ) -> Result<ReissueAcknowledgment> {
        self.run_changed(move |ctx| {
            let decision = reissue_decision(ctx, principal, event)?;
            let window = ctx.operational()?.airlock_window;
            let typed = TypedDecision::Identity(decision);
            let id = crate::ceremony::proposal(ctx.principal()?, &typed, ctx.now, ctx.now)?.id;
            if let Some(at) = ctx.tx.get(REISSUE_SEEN, id.as_bytes())? {
                return Ok(ReissueAcknowledgment::Seen(at));
            }
            let (proposal, _) = crate::ceremony::require_once(ctx, typed, window)?;
            Ok(ReissueAcknowledgment::Pending(proposal))
        })
        .await
    }
}
