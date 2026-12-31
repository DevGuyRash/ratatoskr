//! Shortening a live link and cleaning the short URL up (PRD §13.7, §10.6, E5).
//!
//! Only the creating endpoint calls a shortener, never the broker, and only after the link is
//! live: the long URL it sends is the public URL without its fragment. Both calls are mediated
//! external effects of their own, journaled before they happen. They run on the common
//! [`EffectRunner`](crate::EffectRunner) as typed requests of this endpoint's creator, so the
//! shlink key never reaches this crate: the caller supplies the [`ExternalSystem`] that makes
//! the call, and the system is the endpoint's custodian using its bound shlink adapter with the
//! journaled attempt (`EffectPermit::custodian_effect`). The adapter derives the short alias
//! from the journaled external key, so a retry of the same effect asks for the same alias, and
//! this module accepts a short URL only when it ends in exactly that alias.
//!
//! The fragment is appended after shortening ([`short_share_url`]); the shortener never sees a
//! key. The shortener's expiry is cosmetic: revocation at the broker is authoritative, and
//! removing the short name is best-effort cleanup whose failure cannot undo the revocation.
use super::{Saved, WAIT, public_url, saved};
use crate::endpoint::Ctx;
use crate::{
    BrokerClient, CallResult, EffectOutcome, EffectPermit, EffectRunner, Endpoint,
    ExternalDeclaration, ExternalResponse, ExternalSystem, LookupAnswer, Result,
};
use rtk_links::LinkVerb;
use rtk_policy::{OperationDescriptor, OperationRegistry, Right};
use rtk_proto::Audience;
use rtk_types::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The typed request that creates a link's short URL.
pub const SHORTEN: &str = "link.shorten";
/// The typed request that deletes it.
pub const UNSHORTEN: &str = "link.unshorten";
const STATE: &str = "link-shortener";
/// The most tags a shortened link carries, and the longest tag.
pub const MAX_TAGS: usize = 32;
pub const MAX_TAG_BYTES: usize = 128;

/// What a creator asks to have shortened (§13.7): the shortener's HTTPS origin, the sealed
/// handle of its own shlink key in the endpoint's custody, a visit limit and tags.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortenSpec {
    pub origin: String,
    pub credential: SecretHandleId,
    pub max_visits: u32,
    pub tags: Vec<String>,
}

impl ShortenSpec {
    /// A shortener that can be attached to a link of this level and verb: only a sealed `view`
    /// or a drop box, never a ticket (§13.7) and never a handle or a gateway link, with an
    /// exact HTTPS origin, a visit limit and bounded tags.
    pub fn check(&self, level: LinkLevel, verb: LinkVerb) -> Result<()> {
        if matches!(verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
            || !matches!(level, LinkLevel::L1 | LinkLevel::L2)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let origin = rtk_net::Origin::parse(&self.origin)?;
        if origin.as_str() != self.origin
            || !self.origin.starts_with("https://")
            || self.max_visits == 0
            || self.tags.len() > MAX_TAGS
            || self
                .tags
                .iter()
                .any(|tag| tag.len() > MAX_TAG_BYTES || tag.chars().any(char::is_control))
            || self
                .tags
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.tags.len()
        {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }
}

/// The journaled arguments of the create call: everything the shortener receives, and the handle
/// that names the key in custody. There is no fragment, no key and no credential here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortenArgs {
    pub link: LinkId,
    pub origin: String,
    pub credential: SecretHandleId,
    /// The public URL of the link, without its fragment.
    pub long_url: String,
    /// The link's own expiry; the shortener's lifetime is rounded down from it.
    pub expiry: Timestamp,
    pub max_visits: u32,
    pub tags: Vec<String>,
}

/// The journaled arguments of the delete call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnshortenArgs {
    pub link: LinkId,
    pub origin: String,
    pub credential: SecretHandleId,
    pub short_url: String,
}

/// Creation remains at-most-once. Deletion is idempotent and checked by alias (§10.6).
pub(crate) fn register_operations(registry: &mut OperationRegistry) -> Result<()> {
    for (op, class) in [(SHORTEN, EffectClass::E3), (UNSHORTEN, EffectClass::E2)] {
        if registry.contains(op) {
            continue;
        }
        registry.register(OperationDescriptor::new(
            op,
            format!("{op}/1"),
            [Right::new("declassify")?],
            OpClass::Act,
            class,
            E3Stance::AtMostOnce,
            false,
            false,
        )?)?;
    }
    Ok(())
}

/// The short URL of a link, as the shortener released it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortUrl(String);

impl ShortUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The URL to share for a shortened link: the short URL with the link's key appended as its
/// fragment, which the shortener never sees (§13.7).
pub fn short_share_url(
    short: &ShortUrl,
    credential: &super::LinkCredential,
) -> Result<Zeroizing<String>> {
    credential.share_url_at(short.as_str())
}

#[derive(Clone, Serialize, Deserialize)]
struct State {
    create: RequestId,
    create_outbox: crate::OutboxId,
    args: ShortenArgs,
    short: Option<ShortUrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    without_url: Option<WithoutUrl>,
    delete: Option<Deletion>,
    cleanup: Option<ShortCleanup>,
    deleted: bool,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Deletion {
    request: RequestId,
    outbox: crate::OutboxId,
    deadline: Timestamp,
}

/// Why the creator still has a short URL after serving ended (§13.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShortCleanup {
    Pending,
    Retry(Outcome),
    KeyWithdrawn,
    KeyExpired,
}

impl ShortCleanup {
    fn stopped(&self) -> bool {
        matches!(self, Self::KeyWithdrawn | Self::KeyExpired)
    }
}

#[derive(Clone, Serialize, Deserialize)]
enum WithoutUrl {
    Made,
    Ended(Outcome),
}

impl WithoutUrl {
    fn outcome(self) -> Outcome {
        match self {
            Self::Made => Outcome::OutcomeUnknown { reason: None },
            Self::Ended(outcome) => outcome,
        }
    }
}

impl State {
    fn made(&mut self, response: Option<&ExternalResponse>) {
        self.short =
            response.and_then(|r| parse_short(r, &self.args.origin).map(|(short, _)| short));
        self.without_url = self.short.is_none().then_some(WithoutUrl::Made);
    }
}

/// A call to a shortener whose end this endpoint has not recorded: what to ask about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenShortening {
    pub space: SpaceId,
    pub request: RequestId,
    /// The arguments the short URL was created with.
    pub args: ShortenArgs,
    /// For a deletion, the short URL it deletes.
    pub deletes: Option<ShortUrl>,
}

impl OpenShortening {
    /// The short URL the call of `permit` is about. A shortener is asked for the name derived from
    /// the call's own external key, so a creation can have made only this one.
    pub fn short_url(&self, permit: &EffectPermit) -> ShortUrl {
        self.deletes.clone().unwrap_or_else(|| {
            ShortUrl(format!(
                "{}/{}",
                self.args.origin,
                rtk_links::shortener::custody_alias(&permit.ext_key)
            ))
        })
    }
}

/// Wraps the caller's system so that only a result bound to this effect's journaled key is
/// released. A mismatch is ambiguous, never done: the write may have happened.
struct Bound<'a, S> {
    inner: &'a S,
    origin: &'a str,
    create: bool,
}

impl<S: ExternalSystem> ExternalSystem for Bound<'_, S> {
    fn declaration(&self) -> ExternalDeclaration {
        if !self.create {
            return self.inner.declaration();
        }
        // A deterministic alias is no retention horizon (§10.6): the write is E3.
        ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        self.inner.target()
    }
    async fn uses(
        &self,
        ledger: Option<rtk_proto::LedgerId>,
        op: &str,
        args: &[u8],
    ) -> Option<[u8; 32]> {
        self.inner.uses(ledger, op, args).await
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        if !self.create {
            // Check on the first attempt as well as after recovery. The alias
            // may already have expired or been assigned a different destination.
            match self.lookup(permit).await {
                LookupAnswer::Found(response) => return CallResult::Done(response),
                LookupAnswer::NotFound => return self.inner.call(permit, op, args).await,
                // No DELETE was attempted. Recovery of an earlier ambiguous
                // DELETE still uses lookup() directly and remains unresolved.
                LookupAnswer::Refused(outcome) => {
                    return CallResult::Refused(ExternalResponse {
                        status: None,
                        body: outcome.to_string().into_bytes(),
                    });
                }
                _ => return CallResult::NotSent,
            }
        }
        match self.inner.call(permit, op, args).await {
            CallResult::Done(response) => match released(&response, self.origin, permit) {
                Some(_) => CallResult::Done(response),
                None => CallResult::Ambiguous(response),
            },
            other => other,
        }
    }
    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        self.inner.lookup(permit).await
    }
}

/// What the call returns in its response body: the custodian's bounded projection of a created
/// short URL, as one RCE value. Nothing else of the shortener's answer is released.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortReleased {
    pub short_url: String,
}

impl ShortReleased {
    /// The response body that carries this projection.
    pub fn body(&self) -> Result<Vec<u8>> {
        Ok(rtk_codec::to_vec(self)?)
    }
}

/// The short URL a response released: under the shortener's origin, one 52-character alias,
/// nothing else.
fn parse_short(response: &ExternalResponse, origin: &str) -> Option<(ShortUrl, String)> {
    if response.body.len() > 4096 {
        return None;
    }
    let projection: ShortReleased = rtk_codec::from_slice(&response.body).ok()?;
    let alias = projection
        .short_url
        .strip_prefix(origin)?
        .strip_prefix('/')?
        .to_owned();
    (alias.len() == 52
        && alias
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')))
    .then_some((ShortUrl(projection.short_url), alias))
}

/// The short URL released for exactly this effect: its alias is the one derived from the
/// journaled external key.
fn released(response: &ExternalResponse, origin: &str, permit: &EffectPermit) -> Option<ShortUrl> {
    let (short, alias) = parse_short(response, origin)?;
    (alias == rtk_links::shortener::custody_alias(&permit.ext_key)).then_some(short)
}

impl Endpoint {
    /// The short URL of a link this endpoint shortened, while it exists.
    pub async fn link_short_url(&self, link: LinkId) -> Result<Option<ShortUrl>> {
        Ok(self.link_shortening(link).await?.0)
    }

    /// The released URL and whether creation was confirmed without an address.
    pub async fn link_shortening(&self, link: LinkId) -> Result<(Option<ShortUrl>, bool)> {
        self.run(move |ctx| {
            if let Some(state) = ctx.tx.get::<State>(STATE, link.as_bytes())?
                && !state.deleted
            {
                return Ok((
                    state.short,
                    matches!(state.without_url, Some(WithoutUrl::Made)),
                ));
            }
            Ok((None, false))
        })
        .await
    }

    /// The creator's outstanding cleanup, including a key that can no longer be used.
    pub async fn short_cleanup(&self, link: LinkId) -> Result<Option<(ShortUrl, ShortCleanup)>> {
        self.run(move |ctx| {
            let Some(state) = ctx.tx.get::<State>(STATE, link.as_bytes())? else {
                return Ok(None);
            };
            if state.deleted || !saved(ctx, link)?.over(ctx.now) {
                return Ok(None);
            }
            Ok(state
                .short
                .map(|url| (url, state.cleanup.unwrap_or(ShortCleanup::Pending))))
        })
        .await
    }

    /// Retire only a known end of this key. Uncertain standing and a rotation
    /// must allow a later attempt with fresh authority.
    pub async fn stop_short_cleanup(&self, link: LinkId, end: crate::SecretEnd) -> Result<bool> {
        let reason = match end {
            crate::SecretEnd::Revoked { .. } | crate::SecretEnd::Burned => {
                ShortCleanup::KeyWithdrawn
            }
            crate::SecretEnd::Expired => ShortCleanup::KeyExpired,
            _ => return Ok(false),
        };
        self.run_changed(move |ctx| {
            let mut state: State = ctx
                .tx
                .get(STATE, link.as_bytes())?
                .ok_or(Outcome::NotFound)?;
            if !saved(ctx, link)?.over(ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            state.delete = None;
            state.cleanup = Some(reason);
            ctx.tx.put(STATE, link.as_bytes(), &state)?;
            Ok(true)
        })
        .await
    }

    /// The calls to shorteners that ended without a record here, or have not run yet.
    pub async fn open_shortenings(&self) -> Result<Vec<OpenShortening>> {
        self.run(|ctx| {
            let mut open = Vec::new();
            for (_, state) in ctx.tx.scan::<State>(STATE, &[])? {
                let request = match (&state.short, state.delete) {
                    (None, _) if state.without_url.is_none() => state.create,
                    (Some(_), Some(delete)) if !state.deleted => delete.request,
                    _ => continue,
                };
                if let Some(saved) = ctx
                    .tx
                    .get::<Saved>(super::RECORD, state.args.link.as_bytes())?
                {
                    open.push(OpenShortening {
                        space: saved.input.space,
                        request,
                        args: state.args,
                        deletes: state.short,
                    });
                }
            }
            Ok(open)
        })
        .await
    }

    /// Retire a settled creation even if the address was lost or the call was
    /// refused. A deletion still needs confirmation that the alias is gone.
    pub async fn keep_settled_shortening(&self, call: &OpenShortening) -> Result<bool> {
        let (space, request, link) = (call.space, call.request, call.args.link);
        let runner = EffectRunner::new(self.clone());
        let standing = runner.standing(space, request).await?;
        let answer = match standing {
            crate::EffectStanding::Done => runner.done_response(space, request).await?,
            crate::EffectStanding::Ended => None,
            _ => return Ok(false),
        };
        self.run_changed(move |ctx| {
            let mut state: State = ctx
                .tx
                .get(STATE, link.as_bytes())?
                .ok_or(Outcome::NotFound)?;
            if state.create == request {
                if state.short.is_none() && state.without_url.is_none() {
                    if standing == crate::EffectStanding::Done {
                        state.made(answer.as_ref());
                    } else {
                        // Ended includes abandonment. A missing refusal cannot
                        // be reconstructed from that standing alone.
                        state.without_url =
                            Some(WithoutUrl::Ended(Outcome::OutcomeUnknown { reason: None }));
                    }
                }
            } else if state.delete.is_some_and(|delete| delete.request == request)
                && standing == crate::EffectStanding::Done
            {
                state.deleted = true;
            } else {
                return Ok(false);
            }
            ctx.tx.put(STATE, link.as_bytes(), &state)?;
            Ok(true)
        })
        .await
    }

    /// The shortener a link of this endpoint was created with.
    pub async fn link_shortener(&self, link: LinkId) -> Result<Option<ShortenSpec>> {
        self.run(move |ctx| Ok(saved(ctx, link)?.input.shortener))
            .await
    }

    /// Links whose serving ended (revoked, invalidated or expired) and whose short URL has not
    /// been removed: what [`BrokerClient::unshorten_link`] still has to clean up.
    pub async fn links_to_unshorten(&self) -> Result<Vec<LinkId>> {
        self.run(|ctx| {
            let mut due = Vec::new();
            for (_, state) in ctx.tx.scan::<State>(STATE, &[])? {
                if state.short.is_none()
                    || state.deleted
                    || state.cleanup.as_ref().is_some_and(ShortCleanup::stopped)
                {
                    continue;
                }
                let link = state.args.link;
                if let Some(saved) = ctx.tx.get::<Saved>(super::RECORD, link.as_bytes())?
                    && saved.over(ctx.now)
                {
                    due.push(link);
                }
            }
            Ok(due)
        })
        .await
    }
}

/// A token for this device's request about its own link, limited to rights the creator holds.
fn own_capability(ctx: &mut Ctx<'_>, state: &Saved) -> Result<rtk_proto::CapabilityRef> {
    super::mint_own_capability(
        ctx,
        state.input.space,
        super::required_rights(&state.input)?,
    )
}

fn queue(
    ctx: &mut Ctx<'_>,
    state: &Saved,
    op: &str,
    args: Vec<u8>,
    request: RequestId,
) -> Result<(crate::OutboxId, Timestamp)> {
    let deadline = ctx.now.saturating_add(DurationMs::from_mins(10));
    let record = crate::space::load(ctx.tx, state.input.space)?;
    let capability = own_capability(ctx, state)?;
    let (outbox, _) = crate::ops::queue_request(
        ctx,
        crate::RequestSpec {
            space: state.input.space,
            thread: record.main_thread,
            op: op.to_owned(),
            args,
            capability,
            deadline,
            parent: None,
            // Only the creator's endpoints see its own cleanup of its own short name.
            audience: Audience::Principals([ctx.principal()?].into()),
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        },
        None,
        Some(request),
        false,
    )?;
    Ok((outbox, deadline))
}

impl BrokerClient {
    /// Create the short URL of a live link through `system`, once: the request is journaled
    /// before the call, a retry returns the short URL already released, and an ambiguous call
    /// is `outcome-unknown` while the link stays valid without its short name (§10.6).
    pub async fn shorten_link<S: ExternalSystem>(
        &self,
        link: LinkId,
        system: &S,
    ) -> Result<ShortUrl> {
        let (state, space) = self
            .endpoint
            .run_changed(move |ctx| {
                let held = saved(ctx, link)?;
                let spec = held.input.shortener.clone().ok_or(Outcome::PolicyDenied)?;
                if !held.committed || held.ended.is_some() || held.draft.expiry <= ctx.now {
                    return Err(Outcome::NotFound.into());
                }
                if let Some(state) = ctx.tx.get::<State>(STATE, link.as_bytes())? {
                    return Ok((state, held.input.space));
                }
                if held.draft.shortener.as_deref() != Some(spec.origin.as_str()) {
                    return Err(Outcome::PolicyDenied.into());
                }
                let args = ShortenArgs {
                    link,
                    origin: spec.origin.clone(),
                    credential: spec.credential,
                    long_url: public_url(&held.draft, &held.origin)?,
                    expiry: held.draft.expiry,
                    max_visits: spec.max_visits,
                    tags: spec.tags.clone(),
                };
                let request = RequestId::from_bytes(ctx.random());
                let (outbox, _) = queue(ctx, &held, SHORTEN, rtk_codec::to_vec(&args)?, request)?;
                let state = State {
                    create: request,
                    create_outbox: outbox,
                    args,
                    short: None,
                    without_url: None,
                    delete: None,
                    cleanup: None,
                    deleted: false,
                };
                ctx.tx.put(STATE, link.as_bytes(), &state)?;
                Ok((state, held.input.space))
            })
            .await?;
        if let Some(short) = state.short {
            return Ok(short);
        }
        if let Some(ended) = state.without_url {
            return Err(ended.outcome().into());
        }
        let outcome = self
            .run_effect(
                space,
                state.create,
                state.create_outbox,
                &state.args.origin,
                true,
                system,
            )
            .await?;
        self.endpoint
            .run_changed(move |ctx| {
                let mut state: State = ctx
                    .tx
                    .get(STATE, link.as_bytes())?
                    .ok_or(Outcome::NotFound)?;
                match outcome {
                    EffectOutcome::Done { response, .. } => state.made(Some(&response)),
                    EffectOutcome::DoneWithoutAnswer { .. } | EffectOutcome::Recovered { .. } => {
                        state.made(None)
                    }
                    EffectOutcome::FailedDefinite {
                        response,
                        earlier_open: false,
                        ..
                    } => {
                        state.without_url = Some(WithoutUrl::Ended(refusal(&response)));
                    }
                    _ => return Err(Outcome::OutcomeUnknown { reason: None }.into()),
                }
                ctx.tx.put(STATE, link.as_bytes(), &state)?;
                // Commit the settlement even when there is no URL to return.
                Ok(state.short.ok_or_else(|| {
                    state.without_url.map_or(
                        Outcome::OutcomeUnknown { reason: None },
                        WithoutUrl::outcome,
                    )
                }))
            })
            .await?
            .map_err(Into::into)
    }

    /// Delete the short URL after the link's serving ended (§10.6): best-effort cleanup whose
    /// failure never undoes the revocation, which is authoritative at the broker. Idempotent.
    /// The system must look up the deletion's postcondition by request: Found
    /// when the name no longer leads to this link, NotFound only for a match,
    /// and Unknown if it cannot establish the destination.
    pub async fn unshorten_link<S: ExternalSystem>(&self, link: LinkId, system: &S) -> Result<()> {
        let class = EffectRunner::new(self.endpoint.clone())
            .classification(UNSHORTEN, system.declaration())
            .await?
            .class();
        let pending = self
            .endpoint
            .run_changed(move |ctx| {
                let held = saved(ctx, link)?;
                let mut state: State = ctx
                    .tx
                    .get(STATE, link.as_bytes())?
                    .ok_or(Outcome::NotFound)?;
                let short = state.short.clone().ok_or(Outcome::NotFound)?;
                if state.deleted {
                    return Ok(None);
                }
                // Removing the short name is for a link that no longer serves.
                if held.ended.is_none() && held.draft.expiry > ctx.now {
                    return Err(Outcome::PolicyDenied.into());
                }
                if state.cleanup.as_ref().is_some_and(ShortCleanup::stopped) {
                    return Err(Outcome::SecretUseDenied { reason: None }.into());
                }
                if class != EffectClass::E2 {
                    return Err(Outcome::CapabilityAbsent.into());
                }
                // Only deletion can start over after its deadline. Bound checks
                // the current mapping even on the replacement's first attempt.
                let (request, outbox) = match state.delete.filter(|d| d.deadline > ctx.now) {
                    Some(pending) => (pending.request, pending.outbox),
                    None => {
                        let args = UnshortenArgs {
                            link,
                            origin: state.args.origin.clone(),
                            credential: state.args.credential,
                            short_url: short.0,
                        };
                        let request = RequestId::from_bytes(ctx.random());
                        let (outbox, deadline) =
                            queue(ctx, &held, UNSHORTEN, rtk_codec::to_vec(&args)?, request)?;
                        state.delete = Some(Deletion {
                            request,
                            outbox,
                            deadline,
                        });
                        ctx.tx.put(STATE, link.as_bytes(), &state)?;
                        (request, outbox)
                    }
                };
                Ok(Some((held.input.space, request, outbox, state.args.origin)))
            })
            .await?;
        let Some((space, request, outbox, origin)) = pending else {
            return Ok(());
        };
        let (result, retire) = match self
            .run_effect(space, request, outbox, &origin, false, system)
            .await
        {
            Ok(
                EffectOutcome::Done { .. }
                | EffectOutcome::DoneWithoutAnswer { .. }
                | EffectOutcome::Recovered { .. },
            ) => (Ok(()), false),
            Ok(EffectOutcome::FailedDefinite {
                response,
                earlier_open: false,
                ..
            }) => (Err(refusal(&response).into()), true),
            Ok(_) => (Err(Outcome::OutcomeUnknown { reason: None }.into()), false),
            Err(error) => (Err(error), false),
        };
        let failure = result.as_ref().err().map(HasOutcome::outcome);
        self.endpoint
            .run_changed(move |ctx| {
                let mut state: State = ctx
                    .tx
                    .get(STATE, link.as_bytes())?
                    .ok_or(Outcome::NotFound)?;
                // An older worker must not retire another worker's replacement.
                if let Some(reason) = failure {
                    if state.deleted || state.delete.is_none_or(|d| d.request != request) {
                        return Ok(());
                    }
                    state.cleanup = Some(ShortCleanup::Retry(reason));
                    if retire {
                        state.delete = None;
                    }
                } else {
                    state.deleted = true;
                }
                ctx.tx.put(STATE, link.as_bytes(), &state)
            })
            .await?;
        result
    }

    async fn run_effect<S: ExternalSystem>(
        &self,
        space: SpaceId,
        request: RequestId,
        outbox: crate::OutboxId,
        origin: &str,
        create: bool,
        system: &S,
    ) -> Result<EffectOutcome> {
        self.wait_accepted(outbox, WAIT).await?;
        let runner = EffectRunner::new(self.endpoint.clone());
        self.ensure_claim(&runner, space, request).await?;
        let bound = Bound {
            inner: system,
            origin,
            create,
        };
        runner.run(self, space, request, &bound).await
    }
}

fn refusal(response: &ExternalResponse) -> Outcome {
    std::str::from_utf8(&response.body)
        .ok()
        .and_then(|text| text.parse::<Outcome>().ok())
        .unwrap_or(Outcome::Failed)
}
