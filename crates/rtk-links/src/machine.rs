//! Deterministic creation and redemption decisions. Persist a changed row under the space
//! fence before returning its object or receipt. Every input is a current authenticated fact.
use crate::{Error, GatewayDeclaration, LinkVerb, Result, RetrievalMode};
use rtk_crypto::{Rng, sha256};
use rtk_labels::DisclosureLedger;
use rtk_policy::{LinkDecision, LinkRequest, LinkVerdict, OperationRegistry, Right};
use rtk_proto::{ApprovalScope, DisclosurePath, DisclosureState, LedgerId};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Maximum accepted lead of a remote creation/request timestamp. Expiry is never extended.
pub const MAX_CLOCK_SKEW: DurationMs = DurationMs::from_mins(1);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedGateway {
    pub principal: PrincipalId,
    pub origin: String,
    pub declaration: GatewayDeclaration,
}
/// Projection targets carry the signed manifest digest and the separate MLS space, never a
/// claim that a thread is a narrower membership boundary within its source group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinTarget {
    Space,
    Projection {
        space: SpaceId,
        thread: ThreadId,
        manifest_digest: [u8; 32],
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropReceiver {
    pub principal: PrincipalId,
    /// Standard age X25519 recipient; for secret boxes this belongs to the custodian.
    pub age_recipient: String,
    pub secret: bool,
}
/// Source metadata resolved and authorized by the creating endpoint, after signature checks.
#[derive(Clone)]
pub struct SnapshotSource {
    pub message: MessageRef,
    pub kind: Kind,
    pub derivative_allowed: bool,
    pub per_principal_burn: bool,
    pub burn_at: Option<Timestamp>,
    pub ceiling_at: Option<Timestamp>,
}
#[derive(Clone)]
pub struct CreateSpec {
    pub id: LinkId,
    pub creator: PrincipalId,
    pub device: DeviceId,
    pub space: SpaceId,
    pub ledger: LedgerId,
    pub level: LinkLevel,
    pub verb: LinkVerb,
    pub mode: Option<RetrievalMode>,
    pub expiry: Option<Timestamp>,
    /// Counts successful POSTs only. A repeatable GET never consumes a use or promises a
    /// download limit. Once and membership tickets always have exactly one use.
    pub uses: Option<u32>,
    pub sources: Vec<SnapshotSource>,
    pub gateway: Option<NamedGateway>,
    pub shortener: Option<String>,
    pub approve_on_redeem: bool,
    pub join_target: Option<JoinTarget>,
    pub guest_threads: BTreeSet<ThreadId>,
    pub enrollment_org: Option<OrgId>,
    pub receiver: Option<DropReceiver>,
    pub reader: ReachClass,
    /// Public admission key advertised by an L0 space handle.
    pub admission_key: Option<rtk_crypto::X25519Public>,
}
#[derive(Clone)]
pub struct CreationAuthority {
    /// Effective rights after token, role, scope and consent intersection in rtk-policy.
    pub rights: BTreeSet<Right>,
    pub level_enabled: bool,
    pub creator_active: bool,
    /// Must be nonempty: the IDs returned by CapabilityToken::revocation_ids for the
    /// authenticated creator token and its ancestors. Bootstrap must issue a token first.
    /// These IDs are non-secret. Serving lifetime is independent of token mint TTL.
    pub creator_revocation_ids: Vec<Vec<u8>>,
    pub source_label: ConfidentialityLabel,
    /// Absolute end of the space's remaining burn ceiling, if any. This applies to
    /// handles, drop boxes and tickets too, even when there are no snapshot sources.
    pub ceiling_at: Option<Timestamp>,
    pub locked: bool,
    pub gateway_accepted: bool,
    /// Verified approval over the exact immutable scope. The runner consumes it atomically
    /// at the creation commit; prepare/preflight never consumes an approval.
    pub approved_scope: Option<[u8; 32]>,
    /// Completed ceremony over `Declaration::confirmation_scope()`, verified by the endpoint
    /// runner. This binds the resolved declaration, including gateway, level and expiry.
    pub confirmed_scope: Option<[u8; 32]>,
}

/// Sealed `link-created` control payload and room-indicator entry. No fragment or credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub link: LinkId,
    pub space: SpaceId,
    pub creator: PrincipalId,
    pub device: DeviceId,
    pub creator_revocation_ids: Vec<Vec<u8>>,
    pub ledger: LedgerId,
    pub level: LinkLevel,
    pub verb: LinkVerb,
    pub mode: RetrievalMode,
    pub scope: ApprovalScope,
    pub skipped: Vec<MessageRef>,
    pub created_at: Timestamp,
    pub expiry: Timestamp,
    pub uses: Option<u32>,
    pub gateway: Option<NamedGateway>,
    pub shortener: Option<String>,
    pub approve_on_redeem: bool,
    pub join_target: Option<JoinTarget>,
    pub guest_threads: BTreeSet<ThreadId>,
    pub enrollment_org: Option<OrgId>,
    pub receiver: Option<DropReceiver>,
    pub source_label: ConfidentialityLabel,
    pub serving_only: bool,
    pub admission_key: Option<rtk_crypto::X25519Public>,
}
/// A join link's declaration is part of the space's state, where it has to authenticate itself to
/// members admitted later (docs/notes/join-links.md).
impl rtk_proto::Statement for Declaration {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.link.declaration/1",
            rtk_crypto::KeyClass::Device,
        )
    }
}
impl Declaration {
    /// Digest of the complete resolved decision, independent of preparation time. A caller
    /// confirming a draft must retain its absolute expiry when retrying creation.
    pub fn confirmation_scope(&self) -> Result<[u8; 32]> {
        let mut decision = self.clone();
        decision.created_at = Timestamp::from_millis(0);
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.link.create-proposal/2",
            &decision,
        )?)
    }
    pub fn control_message(&self) -> Result<rtk_proto::ControlPayload> {
        Ok(rtk_proto::ControlPayload::Domain {
            name: "link-created".into(),
            body: rtk_codec::to_vec(self)?,
        })
    }
    /// Who gets what by the link (§13.5, §13.8).
    pub fn audience(&self) -> &'static str {
        audience(self.level, self.verb, self.approve_on_redeem)
    }
    pub fn shortener_disclosure(&self) -> Option<String> {
        self.shortener.as_deref().map(shortener_notice)
    }

    /// The limits of sharing and of the broker's observations (§7.2, §13.4–8).
    pub fn sharing_notice(&self) -> String {
        let mut text = self.audience().to_owned();
        if let Some(receiver) = &self.receiver {
            text.push_str(&format!(
                ". Deposits go to {} for screening",
                receiver.principal
            ));
        }
        if matches!(self.level, LinkLevel::L1 | LinkLevel::L2) {
            text.push_str(". Only age protects the exported box. The source space's MLS profile ends at export. Use a native client or local decryptor. In a browser the host's scripts can read the fragment key.");
        }
        if self.level == LinkLevel::L2 {
            text.push_str(" With the full URL the holder can unwrap the outer layer and guess the passphrase offline. ");
            text.push_str(rtk_crypto::WEAK_PASSPHRASE_WARNING);
            text.push_str(" Use a generated passphrase and share it separately.");
        }
        if let Some(short) = self.shortener_disclosure() {
            text.push(' ');
            text.push_str(&short);
        }
        text.push_str(" A fetch does not prove opening or decryption. Expiry and revocation cannot recall acquired copies or keys. A QR code shares the whole link. A mirror bridge or host-readable chat exposes the link to its operator.");
        text
    }
}
pub fn shortener_notice(origin: &str) -> String {
    format!(
        "shortener {origin} sees click metadata. Other implementations of the shortener interface are unlisted and for personal use only. It can redirect a browser to a page that reads the fragment key."
    )
}

pub(crate) fn audience(level: LinkLevel, verb: LinkVerb, approve_on_redeem: bool) -> &'static str {
    match (verb, approve_on_redeem) {
        (LinkVerb::JoinGuest, true) => {
            return "whoever redeems it joins as a guest once its creator compared a code; a guest reads every thread from then on and sends text in the named ones";
        }
        (LinkVerb::JoinGuest, false) => {
            return "whoever obtains the URL joins as a guest, and the host can if the URL crossed a channel it reads: the space is open-sealed while the link is live; a guest reads every thread from then on and sends text in the named ones";
        }
        (LinkVerb::Enroll, true) => {
            return "whoever redeems it becomes a principal of the org once its creator compared a code, and a member of no space";
        }
        (LinkVerb::Enroll, false) => {
            return "whoever obtains the URL becomes a principal of the org, and a member of no space";
        }
        (LinkVerb::View | LinkVerb::Post, _) => {}
    }
    match level {
        LinkLevel::L0 => "instructions only; no content or authority",
        LinkLevel::L1 | LinkLevel::L2 => "holders of link; age encrypted, not MLS protected",
        LinkLevel::L3 => {
            "gateway operator, credential holders and their fetching/processing services"
        }
    }
}

pub struct CreationPlan {
    declaration: Declaration,
    pub decision: LinkDecision,
    operation: rtk_policy::OperationDescriptor,
}
impl CreationPlan {
    pub fn declaration(&self) -> &Declaration {
        &self.declaration
    }
    pub fn operation(&self) -> &rtk_policy::OperationDescriptor {
        &self.operation
    }
    /// Signed write-before-effect record for the existing evidence journal/EffectRunner.
    pub fn disclosure_event(
        &self,
        mut attempt: rtk_proto::AttemptRecord,
        effect_key: &rtk_crypto::EffectKey,
        signer: &rtk_crypto::SigningKey,
    ) -> Result<rtk_proto::AttemptEvent> {
        let d = &self.declaration;
        if attempt.executor != d.device || attempt.time != d.created_at {
            return Err(Error::denied());
        }
        attempt.effect_class = self.operation.effect_class;
        attempt.disclosure_ref = Some(d.ledger);
        attempt.args_commitment = rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
            effect_key,
            "link.create",
            d,
            &d.space,
            &attempt.effect_id,
        )?);
        let intent = rtk_proto::DisclosureIntent {
            webhook: None,
            ledger_id: d.ledger,
            attempt_id: attempt.attempt_id,
            space: d.space,
            object: disclosed_object(d),
            path: DisclosurePath::Link(d.level),
            recipient_class: if d.level == LinkLevel::L3 {
                rtk_proto::RecipientClass::Gateway
            } else {
                rtk_proto::RecipientClass::LinkHolders
            },
            host_operated: d
                .gateway
                .as_ref()
                .is_some_and(|g| !g.declaration.independent()),
            actor: d.device,
            time: d.created_at,
            expiry: Some(d.expiry),
        };
        Ok(rtk_proto::AttemptEvent::new(
            rtk_proto::Signed::sign(attempt, signer)?,
            Some(rtk_proto::Signed::sign(intent, signer)?),
            BTreeSet::new(),
        )?)
    }
    /// An L0 handle discloses no content and grants nothing (§13.5), and its operation is the
    /// broker's own E1 transaction, so it has no attempt to journal and no disclosure intent. It
    /// is named by a ledger ID derived from the link, which the broker's one-ledger-one-link rule
    /// then holds unique.
    pub fn activate_handle(self) -> Result<LedgeredLink> {
        let d = &self.declaration;
        if d.level != LinkLevel::L0
            || d.verb != LinkVerb::View
            || d.admission_key.is_none()
            || d.ledger != handle_ledger(d.link)
        {
            return Err(Error::denied());
        }
        Ok(LedgeredLink(self.declaration))
    }
    /// A label ledger entry can reach Possible only after its signed intent was durably
    /// acknowledged. This guard precedes storage of the live row and sealed declaration.
    pub fn activate(
        self,
        ledger: &DisclosureLedger,
        effect_key: &rtk_crypto::EffectKey,
        now: Timestamp,
    ) -> Result<LedgeredLink> {
        check_ledger(
            ledger,
            &self.declaration,
            DisclosurePath::Link(self.declaration.level),
            now,
        )?;
        let attempt = ledger
            .entry(self.declaration.ledger)
            .ok_or_else(Error::denied)?
            .attempt();
        let commitment = rtk_crypto::args_commitment(
            effect_key,
            "link.create",
            &self.declaration,
            &self.declaration.space,
            &attempt.effect_id,
        )?;
        if commitment != attempt.args_commitment.0 {
            return Err(Error::denied());
        }
        Ok(LedgeredLink(self.declaration))
    }
}
/// The ledger ID an L0 handle carries: no disclosure was ledgered, so the link names its own.
pub fn handle_ledger(link: LinkId) -> rtk_proto::LedgerId {
    rtk_proto::LedgerId::from_bytes(*link.as_bytes())
}
pub struct LedgeredLink(pub(crate) Declaration);
impl LedgeredLink {
    pub fn declaration(&self) -> &Declaration {
        &self.0
    }
}

pub fn prepare(
    spec: CreateSpec,
    authority: &CreationAuthority,
    now: Timestamp,
    registry: &OperationRegistry,
) -> Result<CreationPlan> {
    prepare_with_defaults(
        spec,
        authority,
        now,
        registry,
        &OperationalDefaults::default(),
    )
}
/// PRD §25 C1: use deployment lifetimes only for omitted expiry values. The ordinary
/// creation evaluator still applies each level's maximum, source burns and remaining ceiling.
pub fn prepare_with_defaults(
    spec: CreateSpec,
    authority: &CreationAuthority,
    now: Timestamp,
    registry: &OperationRegistry,
    settings: &OperationalDefaults,
) -> Result<CreationPlan> {
    resolve(spec, authority, now, registry, settings)?
        .authorize(authority.confirmed_scope, authority.approved_scope)
}

/// A proposed disclosure can be rendered and signed, but never activated (§6.9).
pub struct CreationDraft(CreationPlan);

impl CreationDraft {
    pub fn declaration(&self) -> &Declaration {
        self.0.declaration()
    }

    /// Only the execution driver supplies these verified decisions. They must cover
    /// the exact same immutable scope and destination as this proposal.
    pub fn authorize(
        self,
        confirmed_scope: Option<[u8; 32]>,
        approved_scope: Option<[u8; 32]>,
    ) -> Result<CreationPlan> {
        let declaration = &self.0.declaration;
        let operation = &self.0.operation;
        let scope_digest = declaration.confirmation_scope()?;
        if operation.ceremony_required && confirmed_scope != Some(scope_digest) {
            let mut id = [0; 16];
            id.copy_from_slice(&scope_digest[..16]);
            return Err(Error {
                confirmation_scope: Some(scope_digest),
                ..Error::ceremony(ProposalId::from_bytes(id))
            });
        }
        let scope_digest = declaration.scope.digest()?;
        if operation.approval_required && approved_scope != Some(scope_digest) {
            return Err(Error::denied());
        }
        Ok(self.0)
    }
}

pub fn resolve(
    spec: CreateSpec,
    authority: &CreationAuthority,
    now: Timestamp,
    registry: &OperationRegistry,
    settings: &OperationalDefaults,
) -> Result<CreationDraft> {
    settings
        .validate()
        .map_err(|o| Error::new(o, "operational settings"))?;
    let name = format!("link:create:{:?}", spec.level);
    if !registry.contains(&name) {
        return Err(Error::denied());
    }
    let mut operation = registry.resolve(&name);
    // §6.9 requires a human for every gateway. Space policy chooses who and how many.
    operation.approval_required = spec.level == LinkLevel::L3;
    operation.ceremony_required = operation.approval_required;
    let disclosure = spec.level != LinkLevel::L0 && spec.verb == LinkVerb::View;
    // Effective, scope-filtered rights must name the actual operation. A right for an
    // unrelated narrower namespace cannot satisfy the unqualified required right.
    let has = |required: &Right| {
        authority
            .rights
            .iter()
            .any(|r| r == required || (r.as_str().ends_with(":*") && r.covers(required)))
    };
    if !authority.creator_active
        || !authority.level_enabled
        || !operation
            .required_rights
            .iter()
            .filter(|r| disclosure || r.as_str() != "declassify")
            .all(has)
    {
        return Err(Error::denied());
    }
    if authority.creator_revocation_ids.is_empty()
        || authority.creator_revocation_ids.len() > 64
        || authority
            .creator_revocation_ids
            .iter()
            .any(|id| id.is_empty() || id.len() > 512)
    {
        return Err(Error::denied());
    }
    let ticket = matches!(spec.verb, LinkVerb::JoinGuest | LinkVerb::Enroll);
    if ticket && !registry.resolve("invite").required_rights.iter().all(has) {
        return Err(Error::denied());
    }
    if spec.sources.len() > 100_000 || spec.uses == Some(0) {
        return Err(Error::malformed());
    }
    let mode = spec
        .mode
        .unwrap_or_else(|| default_mode(spec.level, spec.verb));
    // A ticket admits once unless its creator says how many it admits (§13.6: `once` is the
    // default). Each redemption is one `POST` either way.
    if (ticket && mode != RetrievalMode::Once && spec.uses.is_none())
        || (spec.verb == LinkVerb::Enroll && mode != RetrievalMode::Once)
        || (spec.level == LinkLevel::L0
            && (mode != RetrievalMode::Repeatable || spec.uses.is_some()))
        || (mode == RetrievalMode::Once && spec.uses.is_some_and(|n| n != 1))
    {
        return Err(Error::denied());
    }
    if (spec.verb == LinkVerb::JoinGuest) != spec.join_target.is_some()
        || (spec.verb == LinkVerb::Post) != spec.receiver.is_some()
    {
        return Err(Error::denied());
    }
    if let Some(receiver) = &spec.receiver {
        receiver
            .age_recipient
            .parse::<rtk_crypto::ClassicAgeRecipient>()
            .map_err(|_| Error::malformed())?;
    }
    if spec.approve_on_redeem && !ticket {
        return Err(Error::denied());
    }
    if (spec.verb == LinkVerb::Enroll) != spec.enrollment_org.is_some()
        || (spec.verb != LinkVerb::JoinGuest && !spec.guest_threads.is_empty())
        || (spec.verb == LinkVerb::JoinGuest && spec.guest_threads.is_empty())
        || (spec.verb != LinkVerb::View && !spec.sources.is_empty())
    {
        return Err(Error::denied());
    }
    if spec.level == LinkLevel::L0 && !spec.sources.is_empty() {
        return Err(Error::denied());
    }
    if (spec.level == LinkLevel::L0) != spec.admission_key.is_some() {
        return Err(Error::denied());
    }
    if spec.level == LinkLevel::L3 {
        let gateway = spec.gateway.as_ref().ok_or_else(Error::denied)?;
        if !authority.gateway_accepted {
            return Err(Error::denied());
        }
        crate::urls::require_https(&rtk_net::Origin::parse(&gateway.origin)?)?;
    } else if spec.gateway.is_some() {
        return Err(Error::denied());
    }
    if let Some(shortener) = &spec.shortener {
        if ticket {
            return Err(Error::denied());
        }
        crate::urls::require_https(&rtk_net::Origin::parse(shortener)?)?;
    }
    let (parameter, default) = lifetime(spec.level, ticket, settings);
    let requested = spec
        .expiry
        .unwrap_or(now.checked_add(default).ok_or_else(Error::malformed)?);
    let duration = requested
        .checked_since(now)
        .filter(|d| *d != DurationMs::ZERO)
        .ok_or_else(Error::denied)?;
    parameter
        .check(rtk_types::defaults::Value::Duration(duration))
        .map_err(|outcome| Error::new(outcome, "link lifetime"))?;
    let mut expiry = authority
        .ceiling_at
        .map_or(requested, |cap| requested.min(cap));
    let mut earliest = authority.ceiling_at;
    let mut scope = Vec::new();
    let mut skipped = Vec::new();
    let mut contains_secret = false;
    let mut contains_per_principal = false;
    for source in spec.sources {
        if source.message.space != spec.space {
            return Err(Error::denied());
        }
        if !source.derivative_allowed {
            skipped.push(source.message);
            continue;
        }
        contains_secret |= source.kind == Kind::Secret;
        contains_per_principal |= source.per_principal_burn;
        for cap in [source.burn_at, source.ceiling_at].into_iter().flatten() {
            expiry = expiry.min(cap);
            earliest = Some(earliest.map_or(cap, |old: Timestamp| old.min(cap)));
        }
        scope.push((source.message.seq, source.message.header_digest));
    }
    if spec.level == LinkLevel::L3
        && spec.verb == LinkVerb::View
        && scope.len() > MAX_GATEWAY_SOURCES
    {
        return Err(Error::malformed());
    }
    if expiry <= now {
        return Err(Error::new(Outcome::TargetBurned, "source lifetime ended"));
    }
    scope.sort();
    if scope.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::malformed());
    }
    let scope = ApprovalScope::Resolved(scope);
    let request = LinkRequest {
        level: spec.level,
        verb: spec.verb,
        retrieval: mode,
        reader: spec.reader,
        target_host_confidential: authority.source_label == ConfidentialityLabel::HostConfidential,
        target_confidentiality: if authority.source_label == ConfidentialityLabel::Transparent {
            Confidentiality::Transparent
        } else {
            Confidentiality::Sealed
        },
        target_locked: authority.locked,
        approve_on_redeem: spec.approve_on_redeem,
        expiry: Some(expiry),
        now,
        contains_view_once: contains_per_principal,
        contains_secret,
        earliest_trigger: earliest,
        author_allows: true,
        ceiling_rights: BTreeSet::new(),
        gateway: spec.gateway.as_ref().map(|g| g.declaration.clone()),
        get_only_reader: spec.reader == ReachClass::R0,
        ..LinkRequest::default()
    };
    let decision = rtk_policy::evaluate_link(registry, &request)?;
    match &decision.verdict {
        LinkVerdict::SafeOnOpeningPath | LinkVerdict::LabeledDowngrade(_) => {}
        LinkVerdict::NotAvailable | LinkVerdict::NotHostProof => {
            return Err(Error::new(
                Outcome::UnsupportedForReachClass,
                "reader cannot open link",
            ));
        }
        _ => return Err(Error::denied()),
    }
    if !crate::pages::supports(spec.reader, spec.level, spec.verb) {
        return Err(Error::new(
            Outcome::UnsupportedForReachClass,
            "reader cannot perform verb",
        ));
    }
    let declaration = Declaration {
        link: spec.id,
        space: spec.space,
        creator: spec.creator,
        device: spec.device,
        creator_revocation_ids: authority.creator_revocation_ids.clone(),
        ledger: spec.ledger,
        level: spec.level,
        verb: spec.verb,
        mode,
        scope,
        skipped,
        created_at: now,
        expiry,
        uses: if mode == RetrievalMode::Once {
            Some(1)
        } else {
            spec.uses
        },
        gateway: spec.gateway,
        shortener: spec.shortener,
        approve_on_redeem: spec.approve_on_redeem,
        join_target: spec.join_target,
        guest_threads: spec.guest_threads,
        enrollment_org: spec.enrollment_org,
        receiver: spec.receiver,
        source_label: authority.source_label,
        serving_only: earliest.is_some(),
        admission_key: spec.admission_key,
    };
    Ok(CreationDraft(CreationPlan {
        decision,
        operation,
        declaration,
    }))
}
/// The immutable selection that a gateway can check in one read (§13.8).
pub const MAX_GATEWAY_SOURCES: usize = 64;

/// Retrieval defaults apply before validating a caller's quota (§13.6).
pub fn default_mode(level: LinkLevel, verb: LinkVerb) -> RetrievalMode {
    if matches!(verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
        || (level == LinkLevel::L3 && verb == LinkVerb::View)
    {
        RetrievalMode::Once
    } else {
        RetrievalMode::Repeatable
    }
}

/// Resolve an omitted lifetime against the deployment's C1 values.
pub fn default_lifetime(
    level: LinkLevel,
    verb: LinkVerb,
    settings: &OperationalDefaults,
) -> DurationMs {
    lifetime(
        level,
        matches!(verb, LinkVerb::JoinGuest | LinkVerb::Enroll),
        settings,
    )
    .1
}

fn lifetime(level: LinkLevel, ticket: bool, settings: &OperationalDefaults) -> (Param, DurationMs) {
    if ticket {
        return (Param::TicketLifetime, settings.ticket_lifetime);
    }
    match level {
        LinkLevel::L0 => (Param::LinkL0Lifetime, settings.link_l0_lifetime),
        LinkLevel::L1 => (Param::LinkL1Lifetime, settings.link_l1_lifetime),
        LinkLevel::L2 => (Param::LinkL2Lifetime, settings.link_l2_lifetime),
        LinkLevel::L3 => (Param::LinkL3Lifetime, settings.link_l3_lifetime),
    }
}
/// The journaled disclosure of a link that is being made: nobody has said yet how it ended.
pub(crate) fn check_ledger(
    ledger: &DisclosureLedger,
    declaration: &Declaration,
    path: DisclosurePath,
    now: Timestamp,
) -> Result<()> {
    check_disclosed(ledger, declaration, path, now)?;
    match ledger.entry(declaration.ledger) {
        Some(entry) if entry.state() == DisclosureState::Possible => Ok(()),
        _ => Err(Error::denied()),
    }
}
/// The journaled disclosure of a link, whether or not its creator has recorded that it was made.
pub(crate) fn check_disclosed(
    ledger: &DisclosureLedger,
    declaration: &Declaration,
    path: DisclosurePath,
    now: Timestamp,
) -> Result<()> {
    let entry = ledger
        .entry(declaration.ledger)
        .ok_or_else(|| Error::new(Outcome::JournalUnavailable, "missing disclosure intent"))?;
    let intent = entry.intent();
    if entry.exported_object() != Some(rtk_labels::ledger::ExportedObjectId::Link(declaration.link))
        || !entry.live(now)
        || intent.space != declaration.space
        || intent.actor != declaration.device
        || intent.path != path
        || intent.expiry != Some(declaration.expiry)
        || intent.object != disclosed_object(declaration)
    {
        return Err(Error::denied());
    }
    Ok(())
}
/// The signed ledger's object. Multiple or zero sources require the declaration
/// to resolve whether a particular message was included.
pub fn disclosed_object(declaration: &Declaration) -> rtk_proto::DisclosedObject {
    if let ApprovalScope::Resolved(items) = &declaration.scope
        && let [(seq, header_digest)] = items.as_slice()
    {
        rtk_proto::DisclosedObject::Message(MessageRef {
            space: declaration.space,
            seq: *seq,
            header_digest: *header_digest,
        })
    } else {
        rtk_proto::DisclosedObject::Space
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Live,
    Consumed,
    Revoked,
    Expired,
    ServingRevoked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IpClass {
    Public,
    Private,
    Oblivious,
    Unknown,
}
impl IpClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Oblivious => "oblivious",
            Self::Unknown => "unknown",
        }
    }
}
/// Serializable broker data; L3 plaintext and every fragment are structurally absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRecord {
    /// Signed at creation so the service can reject message-only reads before redemption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) view_kind: Option<crate::linkbox::ViewKind>,
    pub(crate) declaration: Declaration,
    pub(crate) state: State,
    pub(crate) ciphertext: Option<Vec<u8>>,
    pub(crate) ciphertext_digest: Option<[u8; 32]>,
    pub(crate) ciphertext_available: bool,
    pub(crate) credential_hash: Option<[u8; 32]>,
    pub(crate) redemptions: u32,
    pub(crate) fetches: u64,
    pub(crate) ips: BTreeMap<IpClass, u64>,
    /// Always `None` in a new record: reservations have rows of their own (`crate::tickets`). A
    /// record stored before may name one. Nothing reads it: that ticket was reserved and not used
    /// up, so it is free again, and its redeemer redeems again like anybody else.
    pub(crate) pending: Option<crate::ticket::Redemption>,
}
/// An activated creation record. It cannot be decoded from wire/storage bytes: only a
/// verified, journaled LedgeredLink can construct it. Restored LinkRecords cannot bypass
/// the disclosure gate by being passed to LinkStore::create.
pub struct NewLink(pub(crate) LinkRecord);
impl std::ops::Deref for NewLink {
    type Target = LinkRecord;
    fn deref(&self) -> &LinkRecord {
        &self.0
    }
}
impl NewLink {
    /// Consume the creation proof for a pure-machine simulation. The resulting record
    /// can be persisted/replayed, but cannot be submitted as a fresh creation.
    pub fn into_record(self) -> LinkRecord {
        self.0
    }
    pub fn new(
        link: LedgeredLink,
        ciphertext: Option<Vec<u8>>,
        credential: Option<CredentialHash>,
    ) -> Result<Self> {
        if matches!(link.0.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
            || (link.0.verb == LinkVerb::Post
                && matches!(link.0.level, LinkLevel::L1 | LinkLevel::L2))
        {
            return Err(Error::denied());
        }
        Self::construct(link, ciphertext, credential.map(|c| c.0))
    }
    pub fn view(
        link: LedgeredLink,
        ciphertext: Vec<u8>,
        kind: crate::linkbox::ViewKind,
    ) -> Result<Self> {
        let mut row = Self::new(link, Some(ciphertext), None)?;
        row.set_view_kind(kind)?;
        Ok(row)
    }
    pub(crate) fn set_view_kind(&mut self, kind: crate::linkbox::ViewKind) -> Result<()> {
        if self.declaration.verb != LinkVerb::View
            || !matches!(self.declaration.level, LinkLevel::L1 | LinkLevel::L2)
        {
            return Err(Error::denied());
        }
        self.0.view_kind = Some(kind);
        Ok(())
    }
    pub fn dropbox(link: LedgeredLink, descriptor: crate::dropbox::SealedDropBox) -> Result<Self> {
        if link.0.verb != LinkVerb::Post
            || !matches!(link.0.level, LinkLevel::L1 | LinkLevel::L2)
            || link.0.link != descriptor.link
            || link.0.level != descriptor.level
            || link.0.receiver.as_ref() != Some(&descriptor.receiver)
        {
            return Err(Error::denied());
        }
        let mut row = Self::construct(link, Some(descriptor.ciphertext), None)?;
        row.0.credential_hash = Some(descriptor.credential_hash);
        Ok(row)
    }
    pub fn ticket(link: LedgeredLink, ticket: crate::ticket::SealedTicket) -> Result<Self> {
        if !matches!(link.0.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
            || !matches!(link.0.level, LinkLevel::L1 | LinkLevel::L2)
            || link.0.link != ticket.link
            || link.0.level != ticket.level
        {
            return Err(Error::denied());
        }
        let mut row = Self::construct(link, Some(ticket.ciphertext), None)?;
        row.0.credential_hash = Some(ticket.credential_hash);
        Ok(row)
    }
    pub(crate) fn construct(
        link: LedgeredLink,
        ciphertext: Option<Vec<u8>>,
        credential: Option<[u8; 32]>,
    ) -> Result<Self> {
        match link.0.level {
            LinkLevel::L0 if ciphertext.is_some() || credential.is_some() => {
                return Err(Error::denied());
            }
            LinkLevel::L1 | LinkLevel::L2 if credential.is_some() || ciphertext.is_none() => {
                return Err(Error::denied());
            }
            LinkLevel::L3 if ciphertext.is_some() || credential.is_none() => {
                return Err(Error::denied());
            }
            _ => {}
        }
        if let Some(boxed) = &ciphertext {
            crate::linkbox::bounded_age(boxed)?;
        }
        Ok(Self(LinkRecord {
            view_kind: None,
            declaration: link.0,
            state: State::Live,
            ciphertext_digest: ciphertext.as_ref().map(|b| sha256(b)),
            ciphertext_available: ciphertext.is_some(),
            ciphertext,
            credential_hash: credential,
            redemptions: 0,
            fetches: 0,
            ips: BTreeMap::new(),
            pending: None,
        }))
    }
}
impl LinkRecord {
    /// The hash of the bearer credential that posts to this link: a drop box's, at L1 and L2.
    pub fn deposit_credential(&self) -> Option<[u8; 32]> {
        self.credential_hash.filter(|_| {
            self.declaration.verb == LinkVerb::Post
                && matches!(self.declaration.level, LinkLevel::L1 | LinkLevel::L2)
        })
    }
    pub fn declaration(&self) -> &Declaration {
        &self.declaration
    }
    pub fn state(&self, now: Timestamp) -> State {
        if self.state == State::Live && now >= self.declaration.expiry {
            State::Expired
        } else {
            self.state
        }
    }
    pub fn ciphertext_present(&self) -> bool {
        self.ciphertext_available
    }
    pub fn fetches(&self) -> u64 {
        self.fetches
    }
    pub fn redemptions(&self) -> u32 {
        self.redemptions
    }
    pub fn ip_classes(&self) -> &BTreeMap<IpClass, u64> {
        &self.ips
    }
    pub(crate) fn serving_gate(&self) -> ServingGate {
        ServingGate {
            level: self.declaration.level,
            mode: self.declaration.mode,
            created_at: self.declaration.created_at,
            expiry: self.declaration.expiry,
            state: self.state,
            gateway: self.declaration.gateway.as_ref().map(|g| g.principal),
            creator_revocation_ids: self.declaration.creator_revocation_ids.clone(),
            credential_hash: self.credential_hash,
        }
    }
    pub fn check(&self, facts: &ActionFacts, now: Timestamp) -> Result<()> {
        self.serving_gate().check(facts, now)
    }
    pub fn effective_state(&self, facts: &ActionFacts, now: Timestamp) -> State {
        self.serving_gate().effective_state(facts, now)
    }
    pub fn authorize_header(
        &self,
        authorization: Option<&str>,
        gateway: Option<PrincipalId>,
    ) -> Result<()> {
        self.serving_gate().authorize_header(authorization, gateway)
    }
    /// Execute only on a transaction-local row; rollback discards all changes on any error.
    pub fn redeem(&mut self, ip: IpClass, facts: &ActionFacts, now: Timestamp) -> Result<()> {
        self.check(facts, now)?;
        if self.declaration.level == LinkLevel::L0 {
            return Err(Error::hidden());
        }
        self.record_use(ip)
    }

    /// Apply an already authorized use, including on journal replay.
    pub(crate) fn record_use(&mut self, ip: IpClass) -> Result<()> {
        self.redemptions = self.redemptions.checked_add(1).ok_or_else(Error::denied)?;
        let count = self.ips.entry(ip).or_default();
        *count = count.saturating_add(1);
        if self.declaration.uses.is_some_and(|n| self.redemptions >= n) {
            self.state = State::Consumed;
            self.ciphertext = None;
            self.ciphertext_available = false;
        }
        Ok(())
    }
    pub(crate) fn end(&mut self, state: State) {
        self.state = state;
        self.ciphertext = None;
        self.ciphertext_available = false;
    }
}
/// Small serving projection: hidden responses never parse an unbounded snapshot scope.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ServingGate {
    pub(crate) level: LinkLevel,
    pub(crate) mode: RetrievalMode,
    created_at: Timestamp,
    expiry: Timestamp,
    state: State,
    gateway: Option<PrincipalId>,
    creator_revocation_ids: Vec<Vec<u8>>,
    credential_hash: Option<[u8; 32]>,
}
impl ServingGate {
    fn state(&self, now: Timestamp) -> State {
        if self.state == State::Live && now >= self.expiry {
            State::Expired
        } else {
            self.state
        }
    }
    pub fn check(&self, facts: &ActionFacts, now: Timestamp) -> Result<()> {
        if self.effective_state(facts, now) != State::Live
            || self.created_at > now.saturating_add(MAX_CLOCK_SKEW)
            || !facts.creator_authorized
            || !facts.visible
            || facts.burned
            || !facts.author_allows
        {
            return Err(Error::hidden());
        }
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        if self.level == LinkLevel::L3 && (!facts.delegate_authorized || !facts.burn_synchronized) {
            return Err(Error::hidden());
        }
        Ok(())
    }
    pub fn effective_state(&self, facts: &ActionFacts, now: Timestamp) -> State {
        if self.state(now) != State::Live {
            return self.state(now);
        }
        if facts.burned
            || !facts.creator_authorized
            || !facts.author_allows
            || self
                .creator_revocation_ids
                .iter()
                .any(|id| facts.revoked_capabilities.contains(id))
        {
            State::ServingRevoked
        } else {
            self.state(now)
        }
    }
    pub fn authorize_header(
        &self,
        authorization: Option<&str>,
        gateway: Option<PrincipalId>,
    ) -> Result<()> {
        if self.level != LinkLevel::L3 {
            return Ok(());
        }
        if gateway != self.gateway {
            return Err(Error::hidden());
        }
        let supplied = authorization
            .and_then(|a| a.strip_prefix("Bearer "))
            .filter(|s| s.len() == 22)
            .and_then(|s| data_encoding::BASE64URL_NOPAD.decode(s.as_bytes()).ok())
            .map(Zeroizing::new);
        let supplied = supplied
            .filter(|b| b.len() == 16)
            .ok_or_else(Error::hidden)?;
        if !self
            .credential_hash
            .is_some_and(|expected| bool::from(expected.ct_eq(&sha256(&supplied))))
        {
            return Err(Error::hidden());
        }
        Ok(())
    }
}
/// Computed by the serving assembler from current authenticated policy/burn projections.
#[derive(Clone, Debug)]
pub struct ActionFacts {
    /// The current public key from the sequenced policy, for L0 instructions only.
    pub admission_key: Option<rtk_crypto::X25519Public>,
    pub creator_authorized: bool,
    pub revoked_capabilities: BTreeSet<Vec<u8>>,
    pub visible: bool,
    pub rate_allowed: bool,
    pub burned: bool,
    pub author_allows: bool,
    pub delegate_authorized: bool,
    pub burn_synchronized: bool,
}

pub struct GatewayCredential(Zeroizing<[u8; 16]>);
#[derive(Clone, Copy)]
pub struct CredentialHash([u8; 32]);
impl GatewayCredential {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut token = Zeroizing::new([0; 16]);
        rng.fill_bytes(token.as_mut());
        Self(token)
    }
    pub fn verifier(&self) -> CredentialHash {
        CredentialHash(sha256(self.0.as_ref()))
    }
    pub fn authorization(&self) -> Zeroizing<String> {
        let encoded = Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(self.0.as_ref()));
        Zeroizing::new(format!("Bearer {}", encoded.as_str()))
    }
}
