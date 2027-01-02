//! Webhooks of a member whose space a partner sequences (PRD §17.3, §18.7: they are homed on the
//! registrant's own broker).
//!
//! The registrant's broker keeps the hook with its sink URL and runs it. The sequencer records that the
//! registration exists and whose it is, and answers what only it can know: whether that member still has
//! the right, what happened in the space, and what the device has read. It never holds the sink.
use crate::{
    BrokerError, BrokerResult,
    context::{Caller, Shared, authority},
    federation::{Federation, Origin, Route},
    member_hook::{Operation, denied},
    ping_hook::Activity,
    wire::{self},
};
use rtk_env::log::{Step, note};
use rtk_proto::{BrokerId, DedupKey, RegistrationKind, Scope};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{
    DeviceId, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, RegistrationId,
    RetentionClass, Seq, SpaceId,
};
use rtk_webhooks::registration::Kind;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// The space of a hook, and the scope of this broker's stores that keeps it: the space itself, or, for
/// one that a partner sequences, a scope of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) space: SpaceId,
    pub(crate) kept: SpaceId,
}

impl Place {
    pub(crate) const fn here(space: SpaceId) -> Self {
        Self { space, kept: space }
    }
    pub(crate) fn abroad<P, J>(shared: &Shared<P, J>, space: SpaceId) -> BrokerResult<Self> {
        Ok(Self {
            space,
            kept: shared.keys.hook_scope(space)?,
        })
    }
    pub(crate) fn is_abroad(self) -> bool {
        self.space != self.kept
    }
}

/// What a hook's broker asks the space's sequencer. It names no session, so it neither needs nor ends
/// one of the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookQuestion {
    /// None before it is declared.
    pub(crate) registration: Option<RegistrationId>,
    pub(crate) kind: Kind,
    pub(crate) ask: Ask,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Ask {
    /// Whether the registration stands.
    Standing,
    /// Record it.
    Declare,
    /// Where the log ends.
    Tail,
    /// What a page of the log after this position is.
    Activity { after: Seq, through: Option<Seq> },
    /// How far the device has read, once these may be delivered to it.
    Deliver(Vec<(MessageRef, bool)>),
}

/// The answer, given only while the registration is its owner's and the owner has the right.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookFacts {
    pub(crate) seq: Seq,
    pub(crate) activity: Option<Activity>,
    pub(crate) retention: Option<(Generation, RetentionClass)>,
}

/// The members with hooks in one such scope, as they last showed themselves here. Their credentials are
/// renewed while a hook lives, and the sequencer takes no lapsed one.
type Owners = BTreeMap<DeviceId, Caller>;

pub(crate) fn owners_key() -> DedupKey {
    wire::state_key("hook-owners", &[])
}

async fn owners<P, J>(shared: &Arc<Shared<P, J>>, kept: SpaceId) -> BrokerResult<Owners>
where
    P: PrimaryStore,
{
    Ok(shared
        .journals
        .primary
        .read_register(kept, owners_key())
        .await?
        .as_deref()
        .map(wire::decode)
        .transpose()?
        .unwrap_or_default())
}

/// The owners' record with `owner` in it, for [`Operation::Owner`].
pub(crate) fn with_owner(
    stored: Option<&[u8]>,
    owner: Caller,
    now: rtk_types::Timestamp,
    limit: usize,
) -> BrokerResult<Vec<u8>> {
    let mut owners: Owners = stored.map(wire::decode).transpose()?.unwrap_or_default();
    owners.retain(|_, held| held.credential.statement.expiry > now);
    if owners.len() >= limit && !owners.contains_key(&owner.device) {
        return Err(BrokerError::refused(Outcome::Overloaded));
    }
    owners.insert(owner.device, owner);
    wire::encode(&owners)
}

/// A device showed itself here with these papers: its hooks at partners go on with them.
pub(crate) fn returned<P, J>(shared: &Arc<Shared<P, J>>, caller: &Caller)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scopes = shared.member_hooks.abroad_of(caller.device);
    if scopes.is_empty() {
        return;
    }
    let (broker, caller) = (shared.clone(), caller.clone());
    shared.tracker.spawn(async move {
        for kept in scopes {
            if let Err(error) = keep_owner(&broker, kept, &caller).await {
                note!(
                    Warn,
                    Step::Delivery,
                    "the owner of webhooks at a partner was not renewed",
                    space = kept,
                    device = caller.device,
                    outcome = error.outcome()
                );
            }
        }
    });
}

async fn keep_owner<P, J>(
    shared: &Arc<Shared<P, J>>,
    kept: SpaceId,
    caller: &Caller,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if owners(shared, kept).await?.get(&caller.device) != Some(caller) {
        Operation::Owner(Box::new(caller.clone()))
            .submit_to(shared, kept, true, caller.device)
            .await?;
    }
    shared.member_hooks.keep_abroad(caller.device, kept);
    Ok(())
}

/// After a restart: whose papers to renew.
pub(crate) async fn recover<P, J>(shared: &Arc<Shared<P, J>>, kept: SpaceId) -> BrokerResult<()>
where
    P: PrimaryStore,
{
    for device in owners(shared, kept).await?.into_keys() {
        shared.member_hooks.keep_abroad(device, kept);
    }
    Ok(())
}

/// Whether `owner` may have a webhook of `kind` in the space.
pub(crate) async fn allowed<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    kind: Kind,
    owner: &Caller,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let question = HookQuestion {
        registration: None,
        kind,
        ask: Ask::Standing,
    };
    facts(shared, place, owner, question).await.map(drop)
}

/// The starting cursor of a new ping, before either broker owns the
/// registration. The sequencer checks the member and ping right as usual.
pub(crate) async fn ping_cursor<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    owner: &Caller,
) -> BrokerResult<Seq>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !place.is_abroad() {
        return crate::ping_hook::tail(shared, place.space, Seq(0)).await;
    }
    let question = HookQuestion {
        registration: None,
        kind: Kind::Ping,
        ask: Ask::Tail,
    };
    Ok(facts(shared, place, owner, question).await?.seq)
}

/// Have the sequencer record a registration that is about to be kept here. The one of a space of this
/// broker is recorded together with the hook.
pub(crate) async fn declare<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    id: RegistrationId,
    kind: Kind,
    owner: &Caller,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !place.is_abroad() {
        return Ok(());
    }
    keep_owner(shared, place.kept, owner).await?;
    let question = HookQuestion {
        registration: Some(id),
        kind,
        ask: Ask::Declare,
    };
    facts(shared, place, owner, question).await?;
    // Why this broker and not the sequencer: §18.7.
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Broker,
        "a webhook of a space at a partner is kept by its owner's broker",
        registration = id
    );
    Ok(())
}

/// Whether nothing brings the registration back: it was removed, or its owner's device was revoked. A right
/// that is missing now is another matter, since a role can give it again.
pub(crate) async fn ended<P, J>(
    shared: &Arc<Shared<P, J>>,
    kept: SpaceId,
    id: RegistrationId,
    owner: &Caller,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    Ok(authority(shared)
        .registration_removed(kept, id)
        .await?
        .is_some()
        || shared.is_revoked(owner.principal, owner.device).await?)
}

/// The registration is still its owner's, in the journal and by their current rights. With it, what `ask`
/// wants to know.
pub(crate) async fn live<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    id: RegistrationId,
    kind: Kind,
    owner: &Caller,
    ask: Ask,
) -> BrokerResult<HookFacts>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    if shared.is_revoked(owner.principal, owner.device).await? {
        return Err(denied());
    }
    if place.is_abroad() {
        recorded(shared, place.kept, id, owner.principal).await?;
    }
    let question = HookQuestion {
        registration: Some(id),
        kind,
        ask,
    };
    facts(shared, place, owner, question).await
}

/// The authority journal has the registration as `owner`'s, and as not removed.
async fn recorded<P, J>(
    shared: &Arc<Shared<P, J>>,
    scope: SpaceId,
    id: RegistrationId,
    owner: PrincipalId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let authority = authority(shared);
    if authority.registration_owner(scope, id).await? != Some((owner, RegistrationKind::Webhook))
        || authority.registration_removed(scope, id).await?.is_some()
    {
        return Err(denied());
    }
    Ok(())
}

async fn facts<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    owner: &Caller,
    question: HookQuestion,
) -> BrokerResult<HookFacts>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !place.is_abroad() {
        return answer(shared, place.space, owner, question).await;
    }
    let federation = shared.federation.as_ref().ok_or_else(unreachable)?;
    let owner = self::owner(shared, place, owner.clone()).await?;
    let origin = Origin {
        probationary: shared.probationary(owner.org, owner.principal).await?,
        authorities: crate::org_root::trust(shared, owner.org)
            .await?
            .authorities()
            .to_vec(),
        certificate: owner.certificate,
        credential: owner.credential,
        forwarders: Vec::new(),
    };
    let mut nonce = [0; 32];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut nonce);
    let route = Route::new(shared.broker_id(), nonce);
    federation
        .ask_hook(place.space, &[], route, origin, question)
        .await
}

/// `owner` with the papers it last showed here.
pub(crate) async fn owner<P, J>(
    shared: &Arc<Shared<P, J>>,
    place: Place,
    owner: Caller,
) -> BrokerResult<Caller>
where
    P: PrimaryStore,
{
    if !place.is_abroad() {
        return Ok(owner);
    }
    let kept = owners(shared, place.kept).await?.remove(&owner.device);
    Ok(kept.unwrap_or(owner))
}

fn unreachable() -> BrokerError {
    BrokerError::refused(Outcome::TargetUnavailable)
}

/// Answer for a space that this broker sequences.
async fn answer<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    owner: &Caller,
    question: HookQuestion,
) -> BrokerResult<HookFacts>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let HookQuestion {
        registration,
        kind,
        ask,
    } = question;
    let rights = crate::session::member_of(shared, owner, space).await?;
    let right = match kind {
        Kind::MemberDelivery => crate::policy::rights::READ,
        kind => kind.right(),
    };
    if !crate::policy::holds(&rights, right) {
        return Err(denied());
    }
    let authority = authority(shared);
    if ask == Ask::Declare {
        let id = registration.ok_or_else(denied)?;
        if owner.probationary || authority.registration_removed(space, id).await?.is_some() {
            return Err(denied());
        }
        authority
            .declare_registration(space, id, RegistrationKind::Webhook, owner.principal)
            .await?;
        return Ok(HookFacts::default());
    }
    if let Some(id) = registration {
        recorded(shared, space, id, owner.principal).await?;
    }
    let mut facts = HookFacts::default();
    match ask {
        Ask::Standing | Ask::Declare => {}
        Ask::Tail => facts.seq = crate::ping_hook::tail(shared, space, Seq(0)).await?,
        Ask::Activity { after, through } => {
            facts.activity = Some(crate::ping_hook::activity(shared, space, after, through).await?);
        }
        Ask::Deliver(targets) => {
            facts.seq = Operation::Cursor(targets)
                .submit(shared, Place::here(space), owner.device)
                .await?;
            facts.retention = shared
                .journals
                .authority_state(Scope::Space(space), crate::retention_policy::key())
                .await?
                .map(|bytes| wire::decode(&bytes))
                .transpose()?;
        }
    }
    Ok(facts)
}

/// Answer `peer`, which runs the hook or passes the question on, or pass it on toward the sequencer.
pub(crate) async fn answer_peer<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    mut route: Route,
    space: SpaceId,
    mut origin: Origin,
    question: HookQuestion,
) -> Result<HookFacts, Outcome>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let answered = async {
        shared.journals.require_not_fail_closed()?;
        if !federation.speaks_for(peer, origin.credential.statement.org) {
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
        for authority in &origin.authorities {
            shared.renew_authority(authority.clone()).await?;
        }
        let verified = crate::session::verify_origin(
            shared,
            &origin.certificate,
            &origin.credential,
            shared.now(),
            true,
        )
        .await?;
        if crate::space::exists(shared, space).await? {
            if !federation.observe(space, &route, &origin.forwarders) {
                return Err(unreachable());
            }
            let statement = &origin.certificate.statement;
            let owner = Caller {
                device: statement.device,
                principal: statement.principal,
                org: verified.org,
                key: statement.device_key,
                probationary: origin.probationary,
                certificate: origin.certificate.clone(),
                credential: origin.credential.clone(),
            };
            return answer(shared, space, &owner, question).await;
        }
        if route.hops_left <= 1 {
            return Err(unreachable());
        }
        let path = route.path.clone();
        route.path.push(shared.broker_id());
        route.hops_left -= 1;
        origin.forwarders.push(federation.own_statement.clone());
        federation
            .ask_hook(space, &path, route, origin, question)
            .await
    };
    answered.await.map_err(|error| match error.outcome() {
        // Trouble of this broker's own is no word about the registration.
        Outcome::PolicyInputStale
        | Outcome::Failed
        | Outcome::TimedOut
        | Outcome::Overloaded
        | Outcome::Fenced
        | Outcome::JournalUnavailable => Outcome::TargetUnavailable,
        outcome => outcome,
    })
}

/// Everything a partner's member asks of its own hooks (`space` is a partner's), and everything a member
/// asks here of one in a space of this broker.
pub(crate) async fn request<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    place: Place,
    frame: &rtk_proto::Frame,
) -> BrokerResult<Vec<rtk_proto::Frame>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let restricted = || match caller.probationary {
        true => Err(denied()),
        false => Ok(()),
    };
    if !place.is_abroad() {
        // Whoever is no member hears that there is no such space.
        crate::session::member_of(shared, caller, place.space).await?;
    }
    let answer = match frame.op.as_str() {
        wire::ops::MEMBER_HOOK => {
            restricted()?;
            let input: wire::MemberHook = frame.open()?;
            let status = crate::member_hook::request(shared, caller, place, input.action).await?;
            rtk_proto::Frame::wrap(0, &status)?
        }
        wire::ops::OWN_PINGS => rtk_proto::Frame::wrap(
            0,
            &crate::ping_hook::own_pings(shared, caller, place).await?,
        )?,
        wire::ops::PING_HOOK => {
            restricted()?;
            let input: wire::PingHook = frame.open()?;
            let status = crate::ping_hook::request(shared, caller, place, input.action).await?;
            rtk_proto::Frame::wrap(0, &status)?
        }
        wire::ops::INGEST_HOOK => {
            restricted()?;
            let input: wire::IngestHook = frame.open()?;
            let status = crate::ingest_hook::request(shared, caller, place, input.action).await?;
            rtk_proto::Frame::wrap(0, &status)?
        }
        _ => return Err(BrokerError::refused(Outcome::Malformed)),
    };
    Ok(vec![answer])
}

/// Whether this request is about a hook that its owner's own broker keeps, wherever the space is.
pub(crate) fn kept_at_home(cap: &str, op: &str) -> bool {
    cap == wire::AUTHORITY_CAP
        && matches!(
            op,
            wire::ops::MEMBER_HOOK
                | wire::ops::OWN_PINGS
                | wire::ops::PING_HOOK
                | wire::ops::INGEST_HOOK
        )
}

/// The sequencer recorded that `id` was removed: end what this broker keeps of it.
pub(crate) async fn removed<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
    id: RegistrationId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let place = Place::abroad(shared, space)?;
    let owner = authority(shared).registration_owner(place.kept, id).await?;
    // One that the member's own endpoint serves was never kept here.
    if owner != Some((caller.principal, RegistrationKind::Webhook)) {
        return Ok(());
    }
    Operation::Removed(id)
        .submit(shared, place, caller.device)
        .await?;
    crate::ingest_hook::forget(shared, place, id).await
}
