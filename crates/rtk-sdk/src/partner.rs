//! The orgs an administrator trusts beside their own, and which org's root and log count for whom
//! (PRD §18.1: "trust between orgs is explicit: pinned roots plus witnessed KT").
//!
//! A [`PartnerList`] names each partner by the connection file its operator hands out: its root,
//! its broker's key, and its transparency log with that log's witnesses. The root of the own org
//! signs the whole list, and an administrator installs it. The list an endpoint was last given at
//! its start is the one that counts ([`Endpoint::trust_partners`]): a partner that is no longer in
//! it is a stranger again, whatever was recorded of its people.
//!
//! Every org keeps its own log, so a proof is checked against the log of the org whose principal it
//! is about ([`log_of`]), and a head of one log says nothing about another. What this endpoint
//! remembers of each log is kept apart by org and not by the log's origin, which two brokers may
//! share.

use rtk_crypto::{KeyClass, StatementClass};
use rtk_identity::OrgRoot;
use rtk_proto::{Signed, Statement};
use rtk_types::{DurationMs, OrgId, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::endpoint::{Ctx, TrustAnchors};
use crate::provision::Connection;
use crate::space::SpaceRecord;
use crate::store::{Tx, kind};
use crate::trust::SignedBy;
use crate::{Endpoint, KtSource, KtTrust, Result, SdkError};

/// The most partners one list names.
pub const MAX_PARTNERS: usize = 32;

/// The partner orgs of `org`, as its root signs them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerList {
    /// The org whose people trust these partners.
    pub org: OrgId,
    /// Time the operator prepared this complete replacement, covered by the signature.
    pub issued_at: rtk_types::Timestamp,
    pub partners: Vec<Connection>,
}

impl Statement for PartnerList {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.partner-orgs/1", KeyClass::OrgRoot)
    }
}

impl PartnerList {
    /// Read only from this connection's pinned HTTPS origin (§18.1). This
    /// authenticates a public list, never installs it or grants a new pin.
    pub async fn fetch(
        connection: &Connection,
        clock: std::sync::Arc<dyn rtk_env::Clock>,
    ) -> Result<Signed<Self>> {
        use rtk_broker::config::{MAX_PARTNER_LIST, PARTNER_LIST_PATH};
        let source = connection.kt_source(clock.clone())?;
        let destination =
            rtk_net::Destination::parse(&format!("{}{PARTNER_LIST_PATH}", source.broker))?;
        let request = rtk_net::HttpRequest::new(http::Method::GET, destination, Default::default());
        let limits = rtk_net::Limits {
            response_bytes: MAX_PARTNER_LIST,
            ..Default::default()
        };
        let response = source
            .network
            .send(request, limits, rtk_net::SendProgress::default())
            .await?;
        if response.status != http::StatusCode::OK {
            return Err(if response.status == http::StatusCode::NOT_FOUND {
                Outcome::NotFound
            } else {
                Outcome::TargetUnavailable
            }
            .into());
        }
        let list: Signed<Self> = rtk_codec::from_slice(&response.body)?;
        let root = connection.broker.anchor.org_root()?;
        let signed = list.verify(&root.key())?;
        if root.is_compromised() || signed.org != root.org() {
            return Err(Outcome::NotAdmitted.into());
        }
        signed.validate()?;
        signed.check_update(None, clock.now())?;
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Discovery,
            "fetched partner list signed by the pinned organization",
            org = signed.org
        );
        Ok(list)
    }

    const SKEW: DurationMs = DurationMs::from_mins(5);

    /// Check the date again after the operator confirms the prepared list.
    pub fn sign(self, root: &rtk_crypto::SigningKey, now: Timestamp) -> Result<Signed<Self>> {
        self.validate()?;
        self.check_update(None, now)?;
        Ok(Signed::sign(self, root)?)
    }

    /// Whether the list is dated clearly after `now`: whoever signed it had a clock that was ahead,
    /// or this one is behind.
    pub fn dated_ahead(&self, now: Timestamp) -> bool {
        self.issued_at > now.saturating_add(Self::SKEW)
    }

    /// Different lists require increasing dates. A fresh removal of all trust
    /// can clear a future date left by a fast clock, never grant trust.
    pub fn check_update(&self, previous: Option<&Self>, now: Timestamp) -> Result<()> {
        if self.dated_ahead(now) {
            return Err(Outcome::PolicyInputStale.into());
        }
        if let Some(old) = previous
            && self.org == old.org
            && self != old
            && self.issued_at <= old.issued_at
        {
            let reset = old.dated_ahead(now)
                && self.partners.is_empty()
                && self.issued_at.saturating_add(Self::SKEW) >= now;
            if !reset {
                return Err(Outcome::PolicyInputStale.into());
            }
        }
        Ok(())
    }

    /// Check that every entry holds together, and that no org is named twice or is the own one. Nor
    /// is a domain: a name would lead to whichever of the two answers.
    /// Who signed the list is for its reader to check.
    pub fn validate(&self) -> Result<()> {
        if self.partners.len() > MAX_PARTNERS {
            return Err(Outcome::Malformed.into());
        }
        let mut named = BTreeSet::from([self.org]);
        let mut domains = BTreeSet::new();
        for partner in &self.partners {
            partner.validate()?;
            partner.broker.anchor.org_root()?;
            let domain = partner.domain().map(str::to_ascii_lowercase);
            if !named.insert(partner.broker.anchor.org)
                || domain.is_some_and(|domain| !domains.insert(domain))
            {
                return Err(Outcome::Malformed.into());
            }
        }
        Ok(())
    }
}

/// The partner `org`, if the installed list names it, under the keys its server uses now.
pub(crate) fn find(tx: &Tx<'_>, org: OrgId) -> Result<Option<Connection>> {
    tx.get(kind::PARTNER_ORG, org.as_bytes())?
        .map(|listed| crate::server_keys::present(tx, listed))
        .transpose()
}

/// Every partner the installed list names, as [`find`] gives them.
fn all(tx: &Tx<'_>) -> Result<Vec<Connection>> {
    tx.scan::<Connection>(kind::PARTNER_ORG, &[])?
        .into_iter()
        .map(|(_, listed)| crate::server_keys::present(tx, listed))
        .collect()
}

/// Match a public URL to just one installed partner. Different roots may
/// share a log origin, so only the pinned broker address counts here.
pub(crate) fn broker_at(
    tx: &Tx<'_>,
    origin: &str,
) -> Result<Option<crate::provision::RemoteBrokerProvision>> {
    let mut found = None;
    for partner in all(tx)? {
        let destination = rtk_net::Destination::parse(&partner.broker.origin())?;
        if destination.origin().as_str() != origin {
            continue;
        }
        if found.is_some() {
            return Err(Outcome::TargetMismatch.into());
        }
        found = Some(partner.broker);
    }
    Ok(found)
}

/// Whether `principal` is of an org this endpoint trusts no longer. Somebody it holds nothing of is
/// judged elsewhere.
pub(crate) fn parted(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    match crate::facts::load(ctx.tx, principal)? {
        Some(facts) => {
            let org = facts.credential.statement.org;
            Ok(!crate::trust::pins(ctx.tx, &ctx.inner.trust, org)?)
        }
        None => Ok(false),
    }
}

/// The root of the partner `org` as the installed list pins it.
pub(crate) fn root(tx: &Tx<'_>, org: OrgId) -> Result<Option<OrgRoot>> {
    find(tx, org)?
        .map(|partner| Ok(partner.broker.anchor.org_root()?))
        .transpose()
}

/// The partners the installed list names.
pub(crate) fn orgs(tx: &Tx<'_>) -> Result<Vec<OrgId>> {
    Ok(tx
        .scan::<Connection>(kind::PARTNER_ORG, &[])?
        .into_iter()
        .map(|(_, partner)| partner.broker.anchor.org)
        .collect())
}

/// The transparency log of one org, as this endpoint pins it, and where it keeps what it saw of it.
#[derive(Clone, Debug)]
pub(crate) struct OrgLog {
    pub kt: KtTrust,
    /// `None` for the log of this endpoint's own org.
    partner: Option<OrgId>,
}

impl OrgLog {
    /// The log of this endpoint's own org.
    pub(crate) fn own(trust: &TrustAnchors) -> Self {
        Self {
            kt: trust.kt.clone(),
            partner: None,
        }
    }

    /// The partner whose log it is; `None` for the own org's.
    pub(crate) fn partner(&self) -> Option<OrgId> {
        self.partner
    }

    /// Does the evidence name a principal of this log? A device card can supply the
    /// credential separately. A partner's standalone directory answer has to carry it.
    pub(crate) fn check_entry(
        &self,
        trust: &TrustAnchors,
        entry: &rtk_kt::KtEntry,
        standalone: bool,
    ) -> Result<()> {
        if standalone && self.partner.is_some() && entry.credentials.is_empty() {
            return Err(Outcome::PolicyInputStale.into());
        }
        for credential in &entry.credentials {
            let right_log = match self.partner {
                Some(org) => credential.org == org,
                None => trust
                    .org_roots
                    .iter()
                    .any(|root| root.org() == credential.org),
            };
            if !right_log || credential.principal_id != entry.principal {
                return Err(Outcome::SignatureInvalid.into());
            }
            check_home(trust, credential)?;
        }
        Ok(())
    }

    /// Verify a standalone exact-match lookup before it selects a route or a device key.
    pub(crate) fn principal_entry<'a>(
        &self,
        ctx: &Ctx<'_>,
        principal: PrincipalId,
        proof: &'a crate::KtProof,
    ) -> Result<&'a rtk_kt::KtEntry> {
        if proof.lookup.identifier != rtk_kt::LookupIdentifier::Principal(principal) {
            return Err(Outcome::SignatureInvalid.into());
        }
        self.lookup_entry(ctx, proof)
    }

    pub(crate) fn lookup_entry<'a>(
        &self,
        ctx: &Ctx<'_>,
        proof: &'a crate::KtProof,
    ) -> Result<&'a rtk_kt::KtEntry> {
        Ok(self.lookup_with_head(ctx, proof)?.0)
    }

    pub(crate) fn lookup_with_head<'a>(
        &self,
        ctx: &Ctx<'_>,
        proof: &'a crate::KtProof,
    ) -> Result<(&'a rtk_kt::KtEntry, rtk_kt::FreshHead)> {
        let freshness = rtk_kt::evaluate_freshness(
            &proof.checkpoint,
            None,
            &[],
            &self.kt.witnesses,
            ctx.now,
            ctx.bounds()?.kt_max_staleness(),
            &self.kt.origin,
            &self.kt.log_key,
        )?;
        if freshness.require_fresh(ctx.now)?.head() != &proof.lookup.head {
            return Err(Outcome::PolicyInputStale.into());
        }
        // HandleRetired is returned only after verification of the complete map proof.
        let retired = match rtk_kt::verify_lookup(&proof.lookup, self.kt.vrf) {
            Ok(_) => false,
            Err(rtk_kt::KtError::HandleRetired) => true,
            Err(error) => return Err(error.into()),
        };
        let entry = &proof.lookup.entry;
        self.check_entry(&ctx.inner.trust, entry, true)?;
        if crate::verification::kt_conflict(ctx.tx, self, &proof.checkpoint, ctx.now)?.is_some() {
            return Err(rtk_kt::KtError::Contradicted.into());
        }
        if retired {
            if let rtk_kt::LookupIdentifier::Handle(name) = &proof.lookup.identifier
                && let Some(binding) = entry.attributes.iter().find_map(|a| match a {
                    rtk_kt::KtAttribute::Handle(b)
                        if &b.handle == name && b.principal == entry.principal =>
                    {
                        Some(b)
                    }
                    _ => None,
                })
                && let Some(until) = binding.forward_until.filter(|end| {
                    *end > ctx.now
                        && *end <= ctx.now.saturating_add(rtk_types::DurationMs::from_days(90))
                })
                && let [credential] = entry.credentials.as_slice()
                && let Some(org) = crate::trust::root(ctx, credential.org)?.namespace()
                && rtk_identity::normalize_handle(name)?.org == org
            {
                let (principal, org) = entry
                    .attributes
                    .iter()
                    .find_map(|attribute| match attribute {
                        rtk_kt::KtAttribute::HandleForward {
                            from,
                            principal,
                            org,
                        } if from == name => Some((*principal, org.as_str())),
                        _ => None,
                    })
                    .unwrap_or((entry.principal, org));
                if rtk_identity::normalize_handle(&format!("target@{org}"))?.org != org {
                    return Err(Outcome::SignatureInvalid.into());
                }
                return Err(crate::SdkError::HandleForward {
                    principal,
                    org: org.to_owned(),
                    until,
                });
            }
            return Err(Outcome::HandleRetired.into());
        }
        Ok((entry, freshness.require_fresh(ctx.now)?.clone()))
    }

    /// Where a value kept once for each log is.
    pub(crate) fn key(&self, name: &[u8]) -> Vec<u8> {
        match &self.partner {
            None => name.to_vec(),
            Some(org) => [name, b"/", org.as_bytes()].concat(),
        }
    }

    /// Two heads this log signed that cannot both be, if this endpoint ever held them.
    pub(crate) fn conflict(
        &self,
        tx: &Tx<'_>,
    ) -> Result<Option<(rtk_kt::CheckpointNote, rtk_kt::CheckpointNote)>> {
        tx.get(kind::SINGLETON, &self.key(CONFLICT))
    }
}

pub(crate) const CONFLICT: &[u8] = b"kt-contradiction";

/// Within the local log the operator can still assign legacy IDs. A partner
/// cannot establish a home for one of those IDs, even by signing it first.
pub(crate) fn check_home(
    trust: &TrustAnchors,
    credential: &rtk_proto::PrincipalCredential,
) -> Result<()> {
    if credential.home_nonce.is_some()
        || !trust
            .org_roots
            .iter()
            .any(|root| root.org() == credential.org)
    {
        credential.require_home()?;
    }
    Ok(())
}

/// The log that `org` keeps its people in. `not-admitted` for an org this endpoint does not trust.
/// Nothing new is taken from the log of a partner that contradicted itself; the own log's
/// contradiction stops this endpoint's authority as a whole (`facts::fresh_authority_marks`).
pub(crate) fn log_of(tx: &Tx<'_>, trust: &TrustAnchors, org: OrgId) -> Result<OrgLog> {
    if trust.org_roots.iter().any(|root| root.org() == org) {
        return Ok(OrgLog::own(trust));
    }
    let partner = find(tx, org)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let log = OrgLog {
        kt: partner.kt,
        partner: Some(org),
    };
    if log.conflict(tx)?.is_some() {
        return Err(rtk_kt::KtError::Contradicted.into());
    }
    Ok(log)
}

/// The log that names `principal`'s devices: its org's, or the own one for somebody this endpoint
/// holds nothing of, whom only a proof from there can introduce.
pub(crate) fn log_of_principal(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    principal: PrincipalId,
) -> Result<OrgLog> {
    match crate::facts::load(tx, principal)? {
        Some(facts) => log_of(tx, trust, facts.credential.statement.org),
        None => Ok(OrgLog::own(trust)),
    }
}

/// The GroupContext selects a subset of the authenticated log registry.
pub(crate) fn select_pins(policy: &mut rtk_kt::WitnessPolicy, group: &rtk_mls::GroupPolicy) {
    policy.witnesses.retain(|witness| {
        group
            .witness_keys
            .iter()
            .any(|key| key.to_bytes() == witness.public_key.to_bytes())
    });
}

/// How the log of `org` is judged for an admission to `record`'s space, and how many independent
/// witnesses the space asks for (§7.6).
///
/// The number is the space's, and the witnesses belong to the log. A space also names witnesses:
/// they are those of its creator's log, so they select among that log's and no other's. For the
/// people of any other org the installed list decides who witnesses their log. An org whose log has
/// fewer independent witnesses than the space asks for has nobody admitted; the number is never
/// lowered for it.
///
/// Every member has to judge alike, or one keeps an epoch another refuses. So it is the creator's
/// org, which the signed policy fixes, and not the reader's, that decides whether the space asks
/// for witnesses at all: a space made where the log has none has no quorum to ask for. It is never
/// host-confidential.
pub(crate) fn admission_log(
    tx: &Tx<'_>,
    trust: &TrustAnchors,
    record: &SpaceRecord,
    org: OrgId,
    current: rtk_types::ConfidentialityLabel,
) -> Result<(KtTrust, usize)> {
    // An org the list does not name yet is an input to wait for, like a root nobody told this
    // endpoint of: the others may have taken the commit already.
    let listed = |log: Result<OrgLog>| match log {
        Err(SdkError::Outcome(Outcome::NotAdmitted)) => Err(Outcome::PolicyInputStale.into()),
        log => log,
    };
    let log = listed(log_of(tx, trust, org))?;
    let founding = listed(log_of_principal(tx, trust, record.policy.creator))?;
    let mut kt = log.kt;
    // An empty snapshot is an unwitnessed space. A later installation change
    // cannot silently opt it into a quorum, or opt a witnessed space out.
    if record.group.witness_keys.is_empty() {
        if current == rtk_types::ConfidentialityLabel::HostConfidential {
            return Err(rtk_kt::KtError::NoQuorum.into());
        }
        return Ok((kt, 0));
    }
    if founding.kt.witnesses.is_member_operated() {
        return Err(rtk_kt::KtError::NoQuorum.into());
    }
    let asked = u8::try_from(record.policy.witness_k)
        .map_err(|_| SdkError::Outcome(Outcome::PolicyDenied))?;
    if log.partner == founding.partner {
        select_pins(&mut kt.witnesses, &record.group);
    }
    if kt.witnesses.is_member_operated() || kt.witnesses.witnesses.len() < usize::from(asked) {
        return Err(Outcome::PolicyDenied.into());
    }
    kt.witnesses.k = asked;
    Ok((kt, usize::from(asked)))
}

/// A partner org this endpoint trusts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PartnerOrg {
    pub org: OrgId,
    /// The domain of its handles, when its root signed one.
    pub domain: Option<String>,
    /// How many independent witnesses its log is pinned with. 0: only its operator watches it.
    pub witnesses: usize,
    /// Whether its log signed two heads that cannot both be. Nobody of it is admitted since.
    pub contradicted: bool,
}

/// Keep the signed decision even when the file is temporarily absent.
const LATEST: &[u8] = b"latest-partner-list";
const REFUSED: &[u8] = b"partner-list-refused";

impl Endpoint {
    /// Trust the partners `list` names, and no others, from now on; none without a list. The root
    /// of this endpoint's org has to have signed it: the present one, or one the org rotated away
    /// from since. A list that is not this org's leaves the endpoint without partners.
    pub async fn trust_partners(&self, list: Option<Signed<PartnerList>>) -> Result<()> {
        self.run_changed(move |ctx| {
            let judged = match &list {
                Some(list) => crate::receive::verdict(accept(ctx, list).and_then(|()| {
                    let previous = ctx.tx.get::<PartnerList>(kind::SINGLETON, LATEST)?;
                    list.statement.check_update(previous.as_ref(), ctx.now)?;
                    // A partner's space goes on under the key that the signed changes lead to
                    // (§18.1). Another key without them stays another server.
                    for partner in &list.statement.partners {
                        crate::server_keys::take(ctx.tx, &partner.broker.server_rotations)?;
                    }
                    ctx.tx.put(kind::SINGLETON, LATEST, &list.statement)?;
                    Ok(())
                }))?,
                None => Ok(()),
            };
            for (key, _) in ctx.tx.scan::<Connection>(kind::PARTNER_ORG, &[])? {
                ctx.tx.delete(kind::PARTNER_ORG, &key)?;
            }
            match &judged {
                Ok(()) => {
                    for partner in list.iter().flat_map(|list| &list.statement.partners) {
                        let org = partner.broker.anchor.org;
                        ctx.tx.put(kind::PARTNER_ORG, org.as_bytes(), partner)?;
                    }
                    ctx.tx.delete(kind::SINGLETON, REFUSED)?;
                }
                Err(outcome) => ctx.tx.put(kind::SINGLETON, REFUSED, outcome)?,
            }
            crate::receive::retry_waiting(ctx)?;
            Ok(judged)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// The partners this endpoint trusts, or why the list it was given at its start does not count.
    pub async fn partners(&self) -> Result<std::result::Result<Vec<PartnerOrg>, Outcome>> {
        self.run(|ctx| {
            if let Some(outcome) = ctx.tx.get::<Outcome>(kind::SINGLETON, REFUSED)? {
                return Ok(Err(outcome));
            }
            let mut partners = Vec::new();
            for (_, partner) in ctx.tx.scan::<Connection>(kind::PARTNER_ORG, &[])? {
                let org = partner.broker.anchor.org;
                let domain = partner.domain().map(str::to_owned);
                let log = OrgLog {
                    kt: partner.kt,
                    partner: Some(org),
                };
                partners.push(PartnerOrg {
                    org,
                    domain,
                    contradicted: log.conflict(ctx.tx)?.is_some(),
                    witnesses: match log.kt.witnesses.is_member_operated() {
                        true => 0,
                        false => log.kt.witnesses.witnesses.len(),
                    },
                });
            }
            Ok(Ok(partners))
        })
        .await
    }

    /// The pinned broker serving a partner's guest tickets (§18.7).
    pub async fn partner_broker_at(
        &self,
        origin: String,
    ) -> Result<Option<crate::provision::RemoteBrokerProvision>> {
        self.run(move |ctx| broker_at(ctx.tx, &origin)).await
    }

    /// Where `principal`'s entry is read: at the log of the partner it belongs to, over that
    /// partner's public surface, or else from `own`, where this endpoint reads its own org's log.
    pub(crate) async fn log_source(
        &self,
        own: &KtSource,
        principal: PrincipalId,
    ) -> Result<KtSource> {
        let partner = self
            .run(move |ctx| {
                match log_of_principal(ctx.tx, &ctx.inner.trust, principal)?.partner() {
                    Some(org) => find(ctx.tx, org),
                    None => Ok(None),
                }
            })
            .await?;
        match partner {
            Some(partner) => self.partner_source(&partner),
            None => Ok(own.clone()),
        }
    }

    /// What the logs say of somebody this endpoint holds nothing of: its own org's, read from `own`,
    /// or else that of the partner that knows them. Nothing but a log tells whose they are.
    pub(crate) async fn proof_of_stranger(
        &self,
        own: &KtSource,
        principal: PrincipalId,
    ) -> Result<(OrgLog, crate::KtProof)> {
        let request = crate::transparency::kt_lookup_request(principal)?;
        let partners = self
            .run(|ctx| ctx.tx.scan::<Connection>(kind::PARTNER_ORG, &[]))
            .await?;
        let federated = !partners.is_empty();
        let sources = std::iter::once((None, Ok(own.clone()))).chain(partners.into_iter().map(
            |(_, partner)| {
                (
                    Some(partner.broker.anchor.org),
                    self.partner_source(&partner),
                )
            },
        ));
        let mut forged = false;
        let mut unknown = false;
        for (org, source) in sources {
            let source = match source {
                Ok(source) => source,
                Err(error) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Discovery,
                        "the log of a partner cannot be used to look somebody up",
                        org,
                        principal,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                    unknown = true;
                    continue;
                }
            };
            let proof = match crate::transparency::look_up(
                &source.network,
                &source.broker,
                request.clone(),
            )
            .await
            {
                Ok(Some(proof)) => proof,
                Ok(None) => continue,
                Err(error) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Discovery,
                        "a log does not answer who somebody is",
                        org,
                        principal,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                    unknown = true;
                    continue;
                }
            };
            let checked = self
                .run(move |ctx| {
                    let log = match org {
                        Some(org) => log_of(ctx.tx, &ctx.inner.trust, org)?,
                        None => OrgLog::own(&ctx.inner.trust),
                    };
                    log.principal_entry(ctx, principal, &proof)?;
                    Ok((log, proof))
                })
                .await;
            match checked {
                Ok(verified) => return Ok(verified),
                Err(SdkError::Outcome(Outcome::SignatureInvalid)) => {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Discovery,
                        "a log gives a forged proof of who somebody is",
                        org,
                        principal
                    );
                    forged = true;
                }
                Err(error) if crate::receive::item_error(&error) => {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Discovery,
                        "the proof of who somebody is does not hold now",
                        org,
                        principal,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                    unknown = true;
                }
                Err(error) => return Err(error),
            }
        }
        // A dishonest partner cannot preempt the real log. If it was the only
        // answer and the home could still answer later, retry the lookup.
        Err(if unknown {
            Outcome::PolicyInputStale
        } else if forged {
            Outcome::SignatureInvalid
        } else if federated {
            Outcome::PolicyInputStale
        } else {
            Outcome::NotAdmitted
        }
        .into())
    }

    /// The partner whose people have names under `domain`, as its root signed it, and where its log
    /// is read.
    pub(crate) async fn partner_of_domain(
        &self,
        domain: String,
    ) -> Result<Option<(OrgId, KtSource)>> {
        let partner = self
            .run(move |ctx| {
                let listed = ctx.tx.scan::<Connection>(kind::PARTNER_ORG, &[])?;
                Ok(listed
                    .into_iter()
                    .map(|(_, partner)| partner)
                    .find(|partner| partner.domain() == Some(domain.as_str())))
            })
            .await?;
        partner
            .map(|partner| Ok((partner.broker.anchor.org, self.partner_source(&partner)?)))
            .transpose()
    }

    /// The source of `partner`'s log. A network brings a resolver and a TLS client, so the one made
    /// for a partner serves until its entry changes.
    fn partner_source(&self, partner: &Connection) -> Result<KtSource> {
        let org = partner.broker.anchor.org;
        let mut held = self
            .inner
            .partner_sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((made_for, source)) = held.get(&org)
            && made_for == partner
        {
            return Ok(source.clone());
        }
        let source = partner.kt_source(self.clock())?;
        held.insert(org, (partner.clone(), source.clone()));
        Ok(source)
    }

    /// Refresh the signed lists used only to check whether several partner
    /// organizations can share a roster (§18.1). No new pin is learned here.
    pub async fn refresh_partner_lists(&self) -> Result<()> {
        use futures::{StreamExt, stream};
        let partners = self.run(|ctx| all(ctx.tx)).await?;
        if partners.len() < 2 {
            return Ok(());
        }
        stream::iter(partners)
            .for_each_concurrent(4, |partner| async move {
                let org = partner.broker.anchor.org;
                let refresh = async {
                    let signed = PartnerList::fetch(&partner, self.clock()).await?;
                    self.run(move |ctx| {
                        if find(ctx.tx, org)?.as_ref() != Some(&partner) {
                            return Err(Outcome::PolicyInputStale.into());
                        }
                        let previous = ctx.tx.get::<ObservedList>(OBSERVED, org.as_bytes())?;
                        signed.statement.check_update(
                            previous.as_ref().map(|p| &p.signed.statement),
                            ctx.now,
                        )?;
                        ctx.tx.put(
                            OBSERVED,
                            org.as_bytes(),
                            &ObservedList {
                                signed,
                                at: ctx.now,
                            },
                        )
                    })
                    .await
                };
                if let Err(error) = refresh.await {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Discovery,
                        "could not refresh a partner's list for multi-organization admissions",
                        org,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            })
            .await;
        Ok(())
    }

    /// Read the logs of the partners whose people this endpoint shares a space with (§7.6, §7.7):
    /// what a member of another org says it saw of its log is compared with what the log says here.
    /// A partner that cannot be reached keeps what was last seen of it and holds nobody else up.
    pub async fn refresh_partner_logs(&self) -> Result<()> {
        use futures::{StreamExt, stream};
        let partners = self
            .run(|ctx| {
                let mut met = BTreeSet::new();
                for record in crate::space::all(ctx.tx)? {
                    if record.is_operational() {
                        met.extend(orgs_in(ctx, record.space)?);
                    }
                }
                let mut partners = Vec::new();
                for org in met {
                    partners.extend(find(ctx.tx, org)?);
                }
                Ok(partners)
            })
            .await?;
        stream::iter(partners)
            .for_each_concurrent(4, |partner| async move {
                let org = partner.broker.anchor.org;
                let read = async {
                    let source = self.partner_source(&partner)?;
                    self.refresh_partner_log(org, &source).await
                };
                if let Err(error) = read.await {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Discovery,
                        "a partner's log was not read",
                        org,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            })
            .await;
        Ok(())
    }
}

/// Check that a list is this endpoint's org's own.
fn accept(ctx: &Ctx<'_>, list: &Signed<PartnerList>) -> Result<()> {
    list.statement.validate()?;
    let trust = &ctx.inner.trust;
    let org = list.statement.org;
    let own = |org: OrgId| trust.org_roots.iter().any(|root| root.org() == org);
    if !own(org) {
        return Err(Outcome::NotAdmitted.into());
    }
    let partners = &list.statement.partners;
    // A partner's root can sign any domain, this org's as well.
    let mut domains = BTreeSet::new();
    for root in &trust.org_roots {
        let live = crate::trust::root(ctx, root.org())?;
        for root in [root, &live] {
            domains.extend(root.namespace().map(str::to_ascii_lowercase));
        }
    }
    let taken = |domain: &str| domains.contains(&domain.to_ascii_lowercase());
    if partners
        .iter()
        .any(|partner| own(partner.broker.anchor.org) || partner.domain().is_some_and(taken))
    {
        return Err(Outcome::Malformed.into());
    }
    // Whoever stole the root can sign a list too.
    if crate::trust::root(ctx, org)?.is_compromised() {
        return Err(Outcome::PolicyInputStale.into());
    }
    match crate::trust::signed_by(ctx.tx, trust, org, list)? {
        SignedBy::Live | SignedBy::Earlier => Ok(()),
        SignedBy::Replaced | SignedBy::Unknown => Err(Outcome::SignatureInvalid.into()),
    }
}

const OBSERVED: &str = "partner-signed-list";

#[derive(Serialize, Deserialize)]
struct ObservedList {
    signed: Signed<PartnerList>,
    at: Timestamp,
}

/// The local list establishes one edge to each partner. Before introducing
/// a third organization check every other edge in both directions, under
/// current pins. Check again at the Add, including admission by link.
pub(crate) fn require_mutual_trust(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    newcomer: PrincipalId,
) -> Result<()> {
    if orgs(ctx.tx)?.is_empty() {
        return Ok(());
    }
    let members = crate::space::roster(ctx, space)?;
    let trust = &ctx.inner.trust;
    let mut found = BTreeSet::new();
    for principal in members.iter().map(|m| m.principal).chain([newcomer]) {
        let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::PolicyInputStale)?;
        let org = facts.credential.statement.org;
        check_home(trust, &facts.credential.statement)?;
        log_of(ctx.tx, trust, org)?;
        found.insert(org);
    }
    if found.len() <= 2 {
        return Ok(());
    }
    let bound = crate::space::load(ctx.tx, space)?
        .policy
        .kt_max_staleness
        .min(ctx.bounds()?.kt_max_staleness());
    for &org in &found {
        if log_of(ctx.tx, trust, org)?.partner().is_none() {
            continue;
        }
        let observed = ctx
            .tx
            .get::<ObservedList>(OBSERVED, org.as_bytes())?
            .filter(|item| item.at.is_fresh(ctx.now, bound) && item.signed.statement.org == org)
            .ok_or(Outcome::PolicyInputStale)?;
        let root = crate::trust::root(ctx, org)?;
        if root.is_compromised() {
            return Err(Outcome::PolicyInputStale.into());
        }
        let list = observed.signed.verify(&root.key())?;
        for &other in &found {
            if other == org {
                continue;
            }
            let log = log_of(ctx.tx, trust, other)?;
            let key = find(ctx.tx, other)?.map_or(trust.broker, |p| p.broker.broker);
            let peer = crate::trust::root(ctx, other)?;
            // Each list may be older than a change of the other's keys.
            let named = list
                .partners
                .iter()
                .filter(|p| p.broker.anchor.org == other && p.broker.anchor.root == peer.key())
                .map(|p| crate::server_keys::present(ctx.tx, p.clone()))
                .collect::<Result<Vec<_>>>()?;
            if peer.is_compromised()
                || !named
                    .iter()
                    .any(|p| p.broker.broker == key && p.kt == log.kt)
            {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Admission,
                    "partner list does not pin every organization on the proposed roster",
                    space,
                    org
                );
                return Err(Outcome::NotAdmitted.into());
            }
        }
    }
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Admission,
        "all organizations on the proposed roster pin one another",
        space,
        count = found.len()
    );
    Ok(())
}

/// The partner orgs that have a member in `space`.
pub(crate) fn orgs_in(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<BTreeSet<OrgId>> {
    let partners = orgs(ctx.tx)?;
    if partners.is_empty() {
        return Ok(BTreeSet::new());
    }
    let roster = crate::space::roster(ctx, space)?;
    orgs_of(ctx.tx, &roster, partners)
}

/// Partner organizations in an actual or projected membership (§18.6).
pub(crate) fn orgs_of(
    tx: &Tx<'_>,
    roster: &[rtk_proto::DeviceCertificate],
    partners: Vec<OrgId>,
) -> Result<BTreeSet<OrgId>> {
    let mut found = BTreeSet::new();
    let partners: BTreeSet<_> = partners.into_iter().collect();
    if partners.is_empty() {
        return Ok(found);
    }
    for member in roster {
        if let Some(facts) = crate::facts::load(tx, member.principal)? {
            found.extend(partners.get(&facts.credential.statement.org));
        }
    }
    Ok(found)
}
