//! This principal's own directory listing (PRD §13.1, §13.9; spec 11 §2.2, §2.3, §3.1).
//!
//! A principal is listed only by [`BrokerClient::list_principal`], which its controller asks for.
//! Nothing else here can list it: an edit is an operation of its own, which the broker refuses
//! for a principal that is not listed. The broker holds the listing, so every device of the
//! principal reads the same card and its version.
use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result, SdkError};
use rtk_broker::wire::{CardAck, CardPublish, CardRead, CardState, CardUnlist};
use rtk_proto::{Card, CardAvailability, CardSubject, EgressSummary, Signed};
use rtk_types::{
    CapabilityId, ConfidentialityLabel, Discoverability, Outcome, Timestamp, WakeTier,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(10);
/// The last card this device signed: a version it used is never used for another card.
const OWN_CARD: &[u8] = b"principal-card";

/// A principal's public declaration, independent of its private spaces (§13.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalDisclosure {
    pub label: ConfidentialityLabel,
    pub history: String,
    pub egress: EgressSummary,
}

/// The card fields a controller edits. An absent field keeps what the card says.
/// For optional declarations, `Some(None)` withdraws and `Some(Some(value))` publishes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardEdit {
    pub declared_disclosure: Option<Option<PrincipalDisclosure>>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub capabilities: Option<Vec<CapabilityId>>,
    pub accepted_operations: Option<Vec<String>>,
    pub accepts_introductions: Option<bool>,
    pub wake_tier: Option<Option<WakeTier>>,
    pub declared_enforcement: Option<Option<rtk_types::EnforcementClass>>,
    pub declared_reach: Option<Option<rtk_types::ReachClass>>,
    /// The origin of the gateway the principal operates (§17.4); empty removes it.
    pub gateway: Option<String>,
    /// The principal's own handle, which the caller has resolved to it; empty hides it.
    pub handle: Option<String>,
}

/// What a space's directory card says beside what follows from the space's state (§13.1): its
/// name, admission key, join mode, label, history line and egress summary are never written here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceCard {
    pub description: String,
    pub capabilities: Vec<CapabilityId>,
    pub accepted_operations: Vec<String>,
    pub gateway: Option<String>,
}
impl SpaceCard {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
    /// The bounds every member checks, whoever wrote the card.
    pub(crate) fn check(&self) -> Result<()> {
        check_edit(&CardEdit {
            description: Some(self.description.clone()),
            capabilities: Some(self.capabilities.clone()),
            accepted_operations: Some(self.accepted_operations.clone()),
            gateway: self.gateway.clone(),
            ..Default::default()
        })
    }
    /// Apply `edit`. A space's name is its policy's, and availability and handles are a
    /// principal's to declare.
    pub(crate) fn edit(&mut self, edit: CardEdit) -> Result<()> {
        if edit.name.is_some()
            || edit.accepts_introductions.is_some()
            || edit.wake_tier.is_some()
            || edit.declared_enforcement.is_some()
            || edit.declared_reach.is_some()
            || edit.declared_disclosure.is_some()
            || edit.handle.is_some()
        {
            return Err(Outcome::Malformed.into());
        }
        if let Some(description) = edit.description {
            self.description = description;
        }
        if let Some(capabilities) = edit.capabilities {
            self.capabilities = capabilities;
        }
        if let Some(operations) = edit.accepted_operations {
            self.accepted_operations = operations;
        }
        if let Some(gateway) = edit.gateway {
            self.gateway = filled(gateway);
        }
        self.check()
    }
}

/// Listing policy and latest card, including when the operator suppresses it (§20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing {
    pub visibility: Discoverability,
    /// The card in the directory, or the last one before it was unlisted.
    pub card: Option<Card>,
    /// When the declared availability may next change.
    pub availability_editable_at: Option<Timestamp>,
}

/// What a card must disclose whatever its controller writes: an org-managed agent's enrollment
/// (§4.2) and a one-key controller set (§12.9).
fn disclosures(ctx: &Ctx<'_>) -> Result<Vec<String>> {
    let principal = ctx.principal()?;
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    // A linked device still publishes the enrollment of the principal's first device.
    let first = facts
        .chain
        .first()
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let mut lines = Vec::new();
    if let by @ rtk_proto::Admitter::OrgEnrollment(_) = first.certificate.statement.admitted_by {
        lines.push(rtk_labels::labels::enrollment_disclosure(by));
    }
    if let Some(kind) = facts.credential.statement.enrollment_passkey {
        lines.push(format!(
            "First-device authentication: {}.",
            kind.disclosure()
        ));
    }
    let set = crate::identity_journal::settle(ctx)?
        .controller_set
        .or(facts.credential.statement.controller_set);
    if let Some(marking) = set
        .as_ref()
        .and_then(|set| rtk_identity::ControllerCard::from_set(set).marking)
    {
        lines.push(marking.text().into());
    }
    let bindings = crate::identity_bindings::live(ctx, principal)?;
    for key in set.iter().flat_map(|set| set.keys()).chain(
        bindings
            .iter()
            .filter(|b| b.revoked_at().is_none() && b.expiry() > ctx.now)
            .map(|b| b.key()),
    ) {
        let passkey = bindings
            .iter()
            .find(|b| b.key() == key)
            .and_then(|b| b.attestation().passkey_kind());
        if let Some(disclosure) = key.signer_disclosure(passkey) {
            let line = format!("Signing access: {disclosure}");
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    if bindings.iter().any(|binding| {
        !binding.status_sources().is_empty()
            && binding.revoked_at().is_none()
            && binding.status_high_water().is_none_or(|at| {
                !at.is_fresh(ctx.now, rtk_types::defaults::EXTERNAL_KEY_STATUS_POLLING)
            })
    }) {
        lines.push(rtk_labels::ux::STALE_KEY_WARNING.into());
    }
    Ok(lines)
}

fn is_disclosure(line: &str) -> bool {
    line.starts_with("First-device authentication: ")
        || line.starts_with("Signing access: ")
        || line == rtk_labels::ux::STALE_KEY_WARNING
        || line == rtk_identity::IdentityMarking::OneKeyControllerTakeover.text()
        || (line.starts_with("admitted by ") && line.ends_with(" enrollment"))
}

/// The controller's own text of a description, without the disclosures added below it.
pub(crate) fn own_text(description: &str) -> String {
    description
        .lines()
        .filter(|line| !is_disclosure(line))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `text` fits a plaintext card field of at most `max` bytes.
fn plain(text: &str, max: usize) -> bool {
    text.len() <= max && !text.chars().any(|c| c.is_control() && c != '\n')
}

pub(crate) fn check_edit(edit: &CardEdit) -> Result<()> {
    let list = |items: &[String]| {
        items.len() <= 64
            && items
                .iter()
                .all(|item| !item.trim().is_empty() && plain(item, 128) && !item.contains('\n'))
    };
    let gateway = |origin: &str| {
        origin.is_empty()
            || rtk_net::Destination::parse(origin)
                .is_ok_and(|parsed| parsed.protocol() == rtk_net::Protocol::Https)
                && origin.len() <= 256
    };
    let name = |name: &str| !name.trim().is_empty() && plain(name, 256) && !name.contains('\n');
    if let Some(Some(disclosure)) = &edit.declared_disclosure
        && (!plain(&disclosure.history, 1024)
            || disclosure.history.trim().is_empty()
            || disclosure.history.contains('\n')
            || disclosure.egress.bridges.len() > 64
            || disclosure
                .egress
                .bridges
                .iter()
                .any(|bridge| !name(&bridge.platform)))
    {
        return Err(Outcome::Malformed.into());
    }
    if edit.name.as_deref().is_some_and(|value| !name(value))
        || edit
            .description
            .as_deref()
            .is_some_and(|value| !plain(value, 4096))
        || edit
            .capabilities
            .as_ref()
            .is_some_and(|items| items.len() > 64)
        || edit
            .accepted_operations
            .as_ref()
            .is_some_and(|items| !list(items))
        || edit.gateway.as_deref().is_some_and(|value| !gateway(value))
    {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}

/// `value`, unless it is empty, which removes the field.
fn filled(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// Earlier clients put Sealed and zero counts on every principal, with no
/// history. Never show or re-sign those placeholders as actual declarations.
pub(crate) fn displayed(mut card: Card) -> Card {
    if matches!(card.subject, CardSubject::Principal(_)) && card.label_history.trim().is_empty() {
        card.label = None;
        card.egress = None;
    }
    card
}

fn compose(ctx: &Ctx<'_>, previous: Option<&Card>, edit: CardEdit) -> Result<Card> {
    let principal = ctx.principal()?;
    let shown = previous.and_then(|card| card.availability);
    let mut description = vec![own_text(
        &edit
            .description
            .or_else(|| previous.map(|card| card.description.clone()))
            .unwrap_or_default(),
    )];
    description.retain(|text| !text.trim().is_empty());
    description.extend(disclosures(ctx)?);
    let (label, label_history, egress) = match edit.declared_disclosure {
        Some(Some(d)) => (Some(d.label), d.history, Some(d.egress)),
        Some(None) => (None, String::new(), None),
        None => previous
            .map(|old| (old.label, old.label_history.clone(), old.egress.clone()))
            .unwrap_or_default(),
    };
    Ok(Card {
        subject: CardSubject::Principal(principal),
        version: 0,
        name: edit
            .name
            .or_else(|| previous.map(|card| card.name.clone()))
            .ok_or(SdkError::Outcome(Outcome::Malformed))?,
        description: description.join("\n"),
        capabilities: edit
            .capabilities
            .or_else(|| previous.map(|card| card.capabilities.clone()))
            .unwrap_or_default(),
        accepted_operations: edit
            .accepted_operations
            .or_else(|| previous.map(|card| card.accepted_operations.clone()))
            .unwrap_or_default(),
        join_mode: None,
        admission_key: None,
        label,
        label_history,
        owner: principal,
        egress,
        availability: Some(CardAvailability {
            accepts_introductions: edit
                .accepts_introductions
                .or(shown.map(|shown| shown.accepts_introductions))
                .unwrap_or(false),
            wake_tier: edit
                .wake_tier
                .unwrap_or_else(|| shown.and_then(|shown| shown.wake_tier)),
            declared_enforcement: edit
                .declared_enforcement
                .unwrap_or_else(|| shown.and_then(|shown| shown.declared_enforcement)),
            declared_reach: edit
                .declared_reach
                .unwrap_or_else(|| shown.and_then(|shown| shown.declared_reach)),
        }),
        gateway: edit
            .gateway
            .map_or_else(|| previous.and_then(|card| card.gateway.clone()), filled),
        handle: edit
            .handle
            .map_or_else(|| previous.and_then(|card| card.handle.clone()), filled),
        issued_at: ctx.now,
    })
}

/// Where a space's content goes beyond its members, as they declare it (§13.1, §7.5).
pub(crate) fn egress_summary(inventories: &crate::SpaceInventories) -> EgressSummary {
    use rtk_labels::inventory::DestinationKind as Kind;
    let mut bridges: Vec<(String, rtk_proto::BridgeMode)> = Vec::new();
    let mut summary = EgressSummary::default();
    let destinations: std::collections::BTreeMap<_, _> = inventories
        .declarations
        .iter()
        .flat_map(|(_, declaration)| &declaration.statement.destinations)
        .map(|destination| (destination.id, &destination.kind))
        .collect();
    for kind in destinations.into_values() {
        match kind {
            Kind::Bridge { mode, platform } => bridges.push((platform.clone(), *mode)),
            Kind::EgressWebhook => summary.webhooks = summary.webhooks.saturating_add(1),
            Kind::Notify { .. } => {
                summary.notify_registrations = summary.notify_registrations.saturating_add(1);
            }
            _ => {}
        }
    }
    bridges.sort_by_key(|(platform, mode)| (platform.clone(), format!("{mode:?}")));
    bridges.dedup();
    summary.bridges = bridges
        .into_iter()
        .map(|(platform, mode)| rtk_proto::CardBridge { platform, mode })
        .collect();
    summary
}

impl BrokerClient {
    /// List this principal under a card made from its last one and `edit`, or edit the card of
    /// a principal already listed. Repeating it changes nothing.
    pub async fn list_principal(&self, edit: CardEdit) -> Result<Listing> {
        self.write_card(edit, true).await
    }

    /// Edit the card of this listed principal; `not-found` when it is not listed.
    pub async fn edit_listing(&self, edit: CardEdit) -> Result<Listing> {
        self.write_card(edit, false).await
    }

    /// Take this principal out of the directory for the future (§13.9). Repeating it changes
    /// nothing; what was already seen stays seen.
    pub async fn unlist_principal(&self) -> Result<Listing> {
        let state = self.card_state().await?;
        if state.listed
            && let Some(card) = &state.card
        {
            let _: CardAck = self
                .request(
                    &CardUnlist {
                        version: card.statement.version,
                    },
                    WAIT,
                )
                .await?;
        }
        self.listing().await
    }

    /// This principal's own listing.
    pub async fn listing(&self) -> Result<Listing> {
        let state = self.card_state().await?;
        let card = state.card.map(|card| displayed(card.statement));
        let has_handle = self.endpoint.has_active_handle().await?;
        Ok(Listing {
            visibility: if state.listed {
                Discoverability::Listed
            } else if has_handle {
                Discoverability::Unlisted
            } else {
                Discoverability::Private
            },
            card,
            availability_editable_at: state.availability_editable_at,
        })
    }

    async fn write_card(&self, edit: CardEdit, list: bool) -> Result<Listing> {
        check_edit(&edit)?;
        let state = self.card_state().await?;
        if !list && !state.listed {
            return Err(Outcome::NotFound.into());
        }
        let listed = state.listed;
        let card = self
            .endpoint
            .run(move |ctx| {
                let previous = state.card.map(|card| displayed(card.statement));
                let mut card = compose(ctx, previous.as_ref(), edit)?;
                if listed
                    && let Some(previous) = &previous
                    && (Card {
                        version: previous.version,
                        issued_at: previous.issued_at,
                        ..card.clone()
                    }) == *previous
                {
                    return Ok(None);
                }
                let own: Option<Signed<Card>> = ctx.tx.get(kind::SINGLETON, OWN_CARD)?;
                if let Some(own) = &own {
                    own.verify(&crate::evidence::historical_signer(
                        ctx,
                        ctx.inner.device,
                        own,
                    )?)
                    .map_err(|_| crate::store::corrupt("principal card"))?;
                }
                card.version = own
                    .map_or(0, |own| own.statement.version)
                    .max(previous.map_or(0, |card| card.version))
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                let signed = Signed::sign(card, ctx.inner.keys().signing())?;
                ctx.tx.put(kind::SINGLETON, OWN_CARD, &signed)?;
                Ok(Some(signed))
            })
            .await?;
        if let Some(card) = card {
            let _: CardAck = if list {
                self.request(&CardPublish { card }, WAIT).await?
            } else {
                self.request(&rtk_broker::wire::CardEdit { card }, WAIT)
                    .await?
            };
        }
        self.listing().await
    }

    /// The broker's record of this principal's listing, its card authenticated as one a device
    /// of this principal signed.
    async fn card_state(&self) -> Result<CardState> {
        let state: CardState = self.request(&CardRead {}, WAIT).await?;
        self.endpoint
            .run(move |ctx| {
                if let Some(card) = &state.card {
                    let principal = ctx.principal()?;
                    let facts = crate::facts::load(ctx.tx, principal)?
                        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                    if card.statement.subject != CardSubject::Principal(principal)
                        || !facts.keys().any(|key| card.verify(key).is_ok())
                    {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                }
                Ok(state)
            })
            .await
    }
}

impl Endpoint {
    /// Who can find `space`, and its card as the broker shows it.
    pub async fn space_listing(&self, space: rtk_types::SpaceId) -> Result<Listing> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let published: Option<rtk_broker::SpacePolicy> =
                ctx.tx.get(crate::join::BROKER_POLICY, space.as_bytes())?;
            Ok(Listing {
                visibility: record.policy.policy.discoverability,
                card: published
                    .and_then(|policy| policy.card)
                    .map(|card| card.statement),
                availability_editable_at: None,
            })
        })
        .await
    }

    /// Whether the KT entry held here of this principal records an active handle (§13.9).
    async fn has_active_handle(&self) -> Result<bool> {
        self.run(|ctx| {
            let principal = ctx.principal()?;
            Ok(crate::facts::load(ctx.tx, principal)?
                .is_some_and(|facts| facts.active_handles().next().is_some()))
        })
        .await
    }
}
