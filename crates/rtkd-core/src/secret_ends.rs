//! How a secret this principal gave ends, and how the end of a secret somebody gave reaches the
//! custodian here (PRD §7.11 "Revoke and burn", "rotate", §3.9, §8.5).
//!
//! Whether a secret still stands is [`rtk_sdk::SecretStanding`]'s to say, from what every member
//! records of the space. This module does the rest:
//!
//! - **The creator's end** is a file of its own ([`secret_state::End`]), written first under the
//!   handle's lock. Then the custodian here stops, and the space's journal is asked to carry the
//!   end until it answers with a position, or that nobody of this principal is in the space. What
//!   this device believes about the space never settles it. The space hears it from this device as
//!   well, in a sealed word of the endpoint's own ([`rtk_sdk::Endpoint::vouch_for_secrets`]), so a
//!   broker that leaves the entry out hides nothing.
//! - **A rotation** ends the generation before it in the journal before the new one goes out
//!   ([`deliver`]). A holder that is left out, or cannot read the new message, learns it there.
//! - **The custodian** is told again after a restart ([`settle`]). For a service whose restart
//!   the daemon cannot observe, repeat each round to cover a restored backup. Only its creator's end closes a handle there for good; every
//!   other end deletes the envelope and leaves the handle open to a later generation.
use crate::custody::CustodianPeer;
use crate::endpoint::EndpointRuntime;
use crate::ops::{DispatchContext, domain};
use crate::secret_state::{self, End, Published, Record};
use crate::{Error, Result};
use rtk_custodian::protocol::{GateAnswer, GateCall};
use rtk_env::log::{Step, note};
use rtk_sdk::{SecretEnd, SecretGift, SecretRevocationAck, SecretStanding};
use rtk_types::{Generation, HasOutcome, Outcome, RequestId, SecretHandleId, SpaceId};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// How long a use waits for the space's log to reach the feed that was just read.
const CATCH_UP: Duration = Duration::from_secs(5);
/// How long a revocation waits to be confirmed by the device that made the secret.
const CONFIRMATION: Duration = Duration::from_secs(10);
/// How long a sent secret waits for its place in the space.
const ACCEPTANCE: Duration = Duration::from_secs(30);

/// A stop between two steps, for the tests of what goes on after one.
fn failpoint(name: &'static str) -> Result<()> {
    rtk_env::failpoint!(name).map_err(|_| Error::refused(Outcome::Failed, name))
}

/// Whether `gift` stands. Where this device cannot tell, it reads the space's feed and gives the log
/// a moment to follow.
async fn standing(endpoint: &EndpointRuntime, gift: SecretGift) -> Result<SecretStanding> {
    let sdk = endpoint.endpoint();
    let known = sdk.secret_standing(gift).await.map_err(domain)?;
    if known != SecretStanding::Unknown {
        return Ok(known);
    }
    let mut changes = sdk.changes();
    let client = endpoint.sequencer().await?;
    client
        .refresh_secret_authority(sdk.secret_local_space(gift).await.map_err(domain)?)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    let deadline = tokio::time::Instant::now() + CATCH_UP;
    loop {
        let known = sdk.secret_standing(gift).await.map_err(domain)?;
        if known != SecretStanding::Unknown
            || !matches!(
                tokio::time::timeout_at(deadline, changes.changed()).await,
                Ok(Ok(()))
            )
        {
            return Ok(known);
        }
    }
}

/// Refuse unless `gift` stands: `secret-use-denied` once it is over, `policy-input-stale` while
/// that cannot be told.
pub(crate) async fn require_standing(endpoint: &EndpointRuntime, gift: SecretGift) -> Result<()> {
    match standing(endpoint, gift).await? {
        SecretStanding::Stands { .. } => Ok(()),
        SecretStanding::Unknown if rtk_sdk::is_carried_gift(&gift) => Err(Error::Explained {
            outcome: Outcome::PolicyInputStale,
            reason: awaits_maker(&gift),
        }),
        SecretStanding::Unknown => {
            let last = endpoint
                .endpoint()
                .secret_last_vouched(gift)
                .await
                .map_err(domain)?;
            let word = match last {
                _ if gift.device == endpoint.device() => String::new(),
                Some(at) => format!(
                    " Device {}, which gave it, said last at {} that it stands. That counts for three days: if they are over, that device has to be online again, with its clock right.",
                    gift.device,
                    at.rfc3339()
                ),
                None => format!(
                    " Device {}, which gave it, has to be online and say that it stands.",
                    gift.device
                ),
            };
            Err(Error::Explained {
                outcome: Outcome::PolicyInputStale,
                reason: format!(
                    "The secret may have ended, so it waits until this device has read everything in its space.{word}"
                ),
            })
        }
        SecretStanding::Ended(_) => Err(secret_state::over()),
    }
}

/// Why a gift from a space this device is not in waits (§7.11 S1).
pub(crate) fn awaits_maker(gift: &SecretGift) -> String {
    format!(
        "This secret comes from a space you are not in. Device {}, which gave it, confirms every few minutes that it still stands, and a member who forwarded it to you passes that on. No recent confirmation is here, so the secret waits. It can be used again as soon as one arrives. That device and the forwarding member have to be online, and all clocks right. If that member has left or may no longer share it, anybody else who may can forward the same message again.",
        gift.device
    )
}

/// What came of ending a secret: whether the custodian here was told, and the journal's answer.
pub(crate) struct Ending {
    pub stopped: Result<()>,
    pub published: Result<Published>,
}

/// End the secret `handle` this principal created in `space`, everywhere and for good. The caller
/// holds the handle's lock.
pub(crate) async fn end(
    context: &DispatchContext,
    space: SpaceId,
    handle: SecretHandleId,
    burned: bool,
) -> Result<Ending> {
    let (mut end, stopped) = end_here(context, space, handle, burned).await?;
    let published = publish(context, handle, &mut end).await;
    Ok(Ending { stopped, published })
}

/// Finish the local part before waiting on the broker for any handle.
async fn end_here(
    context: &DispatchContext,
    space: SpaceId,
    handle: SecretHandleId,
    burned: bool,
) -> Result<(End, Result<()>)> {
    let state = &context.state_dir;
    let mut end = secret_state::load_end(state, handle)?.unwrap_or(End {
        space,
        burned,
        published: None,
    });
    end.burned |= burned;
    secret_state::save_end(state, handle, &end)?;
    secret_state::clear_staging(state);
    secret_state::remove_rotation(state, handle)?;
    failpoint("secret.end.written")?;
    let stopped = stop(context, handle, &end).await;
    let withdrawn = match context.endpoint() {
        Ok(endpoint) => endpoint
            .endpoint()
            .withdraw_secret(space, handle, None)
            .await
            .map_err(domain),
        Err(error) => Err(error),
    };
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    withdrawn?;
    Ok((end, stopped))
}

/// Have the custodian here perform no further use of a secret this principal ended.
async fn stop(context: &DispatchContext, handle: SecretHandleId, end: &End) -> Result<()> {
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    tell(custodian, closing(handle, end.burned)).await
}

fn closing(handle: SecretHandleId, burned: bool) -> GateCall {
    if burned {
        GateCall::Burn { handle }
    } else {
        GateCall::Revoke { handle }
    }
}

/// Release a staged import without affecting the active generation under the same handle.
pub(crate) async fn finish_import(custodian: &CustodianPeer, record: &Record) -> Result<()> {
    tell(
        custodian,
        GateCall::FinishImport {
            handle: record.policy.handle,
            generation: record.policy.generation,
        },
    )
    .await
}

/// Tell the custodian of an end; one that holds nothing of it has nothing to do.
pub(crate) async fn tell(custodian: &CustodianPeer, call: GateCall) -> Result<()> {
    match custodian.gate(call).await? {
        GateAnswer::Done | GateAnswer::Refused(Outcome::NotFound) => Ok(()),
        GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "custodian revocation")),
        _ => Err(Error::malformed("custodian revocation reply")),
    }
}

/// Ask the space's journal for `end` until it answered.
async fn publish(
    context: &DispatchContext,
    handle: SecretHandleId,
    end: &mut End,
) -> Result<Published> {
    if let Some(published) = end.published {
        return Ok(published);
    }
    let published = post_end(context, handle, end.space).await?;
    end.published = Some(published);
    secret_state::save_end(&context.state_dir, handle, end)?;
    Ok(published)
}

async fn post_end(
    context: &DispatchContext,
    handle: SecretHandleId,
    space: SpaceId,
) -> Result<Published> {
    let client = context.endpoint()?.sequencer().await?;
    failpoint("secret.end.before_publication")?;
    let published = match client
        .revoke_secret(space, handle, None)
        .await
        .map_err(domain)?
    {
        SecretRevocationAck::Committed { position } => Published::At(position),
        SecretRevocationAck::NoneOfYours => Published::NobodyThere,
    };
    failpoint("secret.end.after_publication")?;
    Ok(published)
}

// Never hold a writer lock over background publication. Merge a concurrent burn.
async fn publish_end(context: &DispatchContext, handle: SecretHandleId) -> Result<()> {
    let state = &context.state_dir;
    if let Some(end) = secret_state::load_end(state, handle)?
        && end.published.is_none()
    {
        let published = post_end(context, handle, end.space).await?;
        let _write = secret_state::lock(handle).await;
        if let Some(mut current) = secret_state::load_end(state, handle)?
            && current.published.is_none()
        {
            current.published = Some(published);
            secret_state::save_end(state, handle, &current)?;
        }
    }
    Ok(())
}

/// Whether the device that made `gift` said within a moment that the secret is over. Until it has,
/// a broker that hides the end from it keeps it vouching for the secret.
pub(crate) async fn confirmed_by_maker(
    endpoint: &EndpointRuntime,
    gift: SecretGift,
) -> Result<bool> {
    let sdk = endpoint.endpoint();
    let mut changes = sdk.changes();
    let deadline = tokio::time::Instant::now() + CONFIRMATION;
    loop {
        if sdk.secret_end_confirmed(gift).await.map_err(domain)? {
            return Ok(true);
        }
        if !matches!(
            tokio::time::timeout_at(deadline, changes.changed()).await,
            Ok(Ok(()))
        ) {
            return Ok(false);
        }
    }
}

/// End everything this principal gave in `space`, before it leaves: afterwards nobody could ask
/// the journal for it. Fails where an end could not even be written. Otherwise every end is
/// written, and the result says whether each is published.
pub(crate) async fn end_all_in(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    space: SpaceId,
) -> Result<Result<()>> {
    let me = endpoint.principal();
    let given = endpoint
        .endpoint()
        .secrets_given(space, me)
        .await
        .map_err(domain)?;
    let mut handles: BTreeSet<_> = given.into_iter().map(|gift| gift.handle).collect();
    // One whose message is still on its way out is given as well, and so is one whose end waits.
    for handle in secret_state::created(&context.state_dir) {
        let record = secret_state::load(&context.state_dir, handle?)?;
        if record.space == space && record.payload.is_some() && elsewhere(endpoint, &record) {
            handles.insert(record.policy.handle);
        }
    }
    handles.extend(ending_in(context, space)?);
    let mut unwritten = Ok(());
    let mut unpublished = Ok(());
    let mut pending = Vec::new();
    for handle in handles {
        let _write = secret_state::lock(handle).await;
        match end_here(context, space, handle, false).await {
            Ok((end, _)) if end.published.is_none() => pending.push(handle),
            Ok(_) => {}
            Err(error) if secret_state::load_end(&context.state_dir, handle)?.is_some() => {
                unpublished = Err(error)
            }
            Err(error) => unwritten = Err(error),
        }
    }
    for handle in pending {
        if let Err(error) = publish_end(context, handle).await {
            unpublished = Err(error);
        }
    }
    unwritten?;
    Ok(unpublished.map_err(|error: Error| {
        Error::refused(
            error.outcome(),
            "the secrets you gave in this space are stopped here, but that is not published yet; leave again once the broker is reachable",
        )
    }))
}

/// Whether any device but this one receives `record`'s secret.
pub(crate) fn elsewhere(endpoint: &EndpointRuntime, record: &Record) -> bool {
    record.policy.relay.is_some()
        || record
            .recipients
            .iter()
            .any(|recipient| recipient.device != endpoint.device())
}

/// Refuse to give `record`'s secret, or its next generation, once it ended, and where this device
/// came back into the space since it was made: what it had ended before its return it may have
/// forgotten.
pub(crate) async fn require_givable(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    record: &Record,
) -> Result<()> {
    secret_state::require_not_ended(&context.state_dir, record.policy.handle)?;
    let gift = record.gift()?;
    let sdk = endpoint.endpoint();
    if let SecretStanding::Ended(end) = sdk.secret_standing(gift).await.map_err(domain)?
        && end != SecretEnd::Expired
    {
        return Err(secret_state::over());
    }
    if (elsewhere(endpoint, record) || record.replaces.is_some())
        && !sdk
            .secret_maker_stayed(gift.space, gift.after)
            .await
            .map_err(domain)?
    {
        return Err(Error::refused(
            Outcome::EpochStale,
            "this device left the space and came back since it made the secret, which ended it for everybody else; put it again as a new secret",
        ));
    }
    Ok(())
}

/// Whether the message `record` went out in was withheld because its recipients' yes lapsed while it
/// waited. They are asked again, and it is sent anew.
async fn lapsed(sdk: &rtk_sdk::Endpoint, record: &Record) -> Result<bool> {
    let Some(outbox) = record.outbox else {
        return Ok(false);
    };
    match sdk.outbox_status(outbox).await {
        Ok(status) => Ok(status == rtk_sdk::OutboxStatus::Failed(Outcome::PolicyInputStale)),
        Err(error) if error.outcome() == Outcome::NotFound => Ok(false),
        Err(error) => Err(domain(error)),
    }
}

/// Send an installed generation to the space, once the journal carries the end of the generation
/// before it. Each step can be asked again: the caller holds the handle's lock, and [`settle`]
/// goes on where a crash or a lost connection stopped it.
pub(crate) async fn deliver(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    record: &mut Record,
) -> Result<rtk_types::MessageRef> {
    let sdk = endpoint.endpoint();
    let client = endpoint.sequencer().await?;
    let (handle, generation) = (record.policy.handle, record.policy.generation);
    let again = lapsed(sdk, record).await?;
    if record.outbox.is_none() || again {
        // Installation is durable. Repeat this acknowledgment after a crash before publication.
        if matches!(
            crate::ops::secret::creation_origin(record)?,
            rtk_proto::IngestOrigin::Import | rtk_proto::IngestOrigin::ImportFromDevice
        ) {
            let custodian = context
                .custodian
                .as_ref()
                .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
            finish_import(custodian, record).await?;
        }
        let payload = record
            .payload
            .clone()
            .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "secret activation"))?;
        let burn = sdk
            .secret_burn(record.space, record.policy.expires)
            .await
            .map_err(domain)?;
        if let Some(through) = record.replaces
            && !record.replaced
        {
            // The space hears it whether or not the broker ever answers.
            sdk.withdraw_secret(record.space, handle, Some(through))
                .await
                .map_err(domain)?;
            failpoint("secret.replaced.before_publication")?;
            client
                .revoke_secret(record.space, handle, Some(through))
                .await
                .map_err(|error| {
                    Error::refused(
                        error.outcome(),
                        "the new value is active here; it goes out once the end of the one before it is published",
                    )
                })?;
            // Once: each request is an entry of its own, and spends the allowance that a real
            // revocation needs.
            record.replaced = true;
            secret_state::save(&context.state_dir, record)?;
        }
        rtk_env::failpoints::rendezvous("secret.sealed").await;
        crate::ops::secret::recipients::still_agreed(endpoint, record).await?;
        failpoint("secret.sent.before")?;
        let main_thread = sdk
            .space_info(record.space)
            .await
            .map_err(domain)?
            .main_thread;
        let intent =
            rtk_proto::tagged_digest("ratatoskr.daemon.secret-sent", &(handle, generation))
                .map_err(domain)?;
        let mut key = [0; 16];
        key.copy_from_slice(&intent[..16]);
        let mut compose = rtk_sdk::Compose::new(
            record.space,
            main_thread,
            rtk_proto::Payload::Secret(payload),
        );
        compose.burn = Some(burn);
        let key = RequestId::from_bytes(key);
        let outbox = if again {
            sdk.requeue_idempotent(compose, key, intent).await
        } else {
            sdk.send_idempotent(compose, key, intent).await
        }
        .map_err(domain)?;
        failpoint("secret.sent.after")?;
        record.outbox = Some(outbox);
        secret_state::save(&context.state_dir, record)?;
    }
    let outbox = record
        .outbox
        .ok_or_else(|| Error::malformed("secret message"))?;
    client
        .wait_accepted(outbox, ACCEPTANCE)
        .await
        .map_err(domain)?;
    sdk.sent_ref(outbox).await.map_err(domain)
}

/// What this process told its custodian and its endpoint already.
pub(crate) type Told = BTreeSet<(SecretHandleId, Word)>;
/// Only a supervised child has an observable incarnation. An independent
/// service may have restored its backup even if its identity is unchanged.
pub(crate) fn next_round(told: &mut Told, same_child: bool) {
    told.retain(|(_, word)| {
        *word == Word::Withdrawn
            || (same_child && matches!(word, Word::Closed { .. } | Word::Retired(_)))
    });
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Word {
    /// It was asked whether it holds this generation, and handed it where it did not.
    Holds(Generation),
    Retired(Generation),
    /// The issuer confirmed that this generation's value is revoked.
    Confirmed(Generation),
    Lapsed(Generation),
    Closed {
        burned: bool,
    },
    /// Its end, or its next generation, was offered to the broker.
    Asked,
    /// The endpoint was told of its end, and says it in the space.
    Withdrawn,
}

/// Bring every secret here in line with what is known of it: finish what this principal began to
/// give or to end, and end at the custodian what is over. One that cannot be settled now holds up
/// no other.
pub(crate) async fn settle(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    told: &mut Told,
) -> Result<()> {
    use futures::StreamExt;
    let mut failed = Ok(());
    let mut pending: BTreeMap<SpaceId, Vec<SecretHandleId>> = BTreeMap::new();
    let state = &context.state_dir;
    for entry in secret_state::all_ends(state) {
        let settled = match entry {
            Ok((handle, end)) => {
                if end.published.is_none() && told.insert((handle, Word::Asked)) {
                    pending.entry(end.space).or_default().push(handle);
                }
                settle_end(context, custodian, handle, &end, told).await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = settled {
            failed = Err(error);
        }
        tokio::task::consume_budget().await;
    }
    for entry in secret_state::created(state) {
        let settled = match entry {
            Ok(handle) => {
                settle_created(context, endpoint, custodian, handle, told, &mut pending).await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = settled {
            failed = Err(error);
        }
        tokio::task::consume_budget().await;
    }
    for entry in secret_state::received(state) {
        let settled = match entry {
            Ok(handle) => settle_received(context, endpoint, custodian, handle, told).await,
            Err(error) => Err(error),
        };
        if let Err(error) = settled {
            failed = Err(error);
        }
        tokio::task::consume_budget().await;
    }
    // All local ends precede any server wait. Preserve order within a space.
    let mut posting = futures::stream::iter(pending.into_values())
        .map(|handles| async move {
            let mut result = Ok(());
            for handle in handles {
                if let Err(error) = publish_pending(context, endpoint, handle).await {
                    result = Err(error);
                }
            }
            result
        })
        .buffer_unordered(8);
    while let Some(result) = posting.next().await {
        if result.is_err() {
            failed = result;
        }
    }
    failed
}

async fn publish_pending(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    handle: SecretHandleId,
) -> Result<()> {
    let write = secret_state::lock(handle).await;
    if secret_state::load_end(&context.state_dir, handle)?.is_some() {
        drop(write);
        return publish_end(context, handle).await;
    }
    // The record may have rotated while other handles were closed.
    let mut created = secret_state::load(&context.state_dir, handle)?;
    if (created.outbox.is_none() || lapsed(endpoint.endpoint(), &created).await?)
        && created.payload.is_some()
        && !matches!(
            endpoint
                .endpoint()
                .secret_standing(created.gift()?)
                .await
                .map_err(domain)?,
            SecretStanding::Ended(_)
        )
    {
        deliver(context, endpoint, &mut created).await?;
    }
    Ok(())
}

/// The members opened the space again as another one, because its server's record was lost or split
/// (§18.4). What this device gave in the old one it gives again there: the same policy, which its
/// person confirmed, and the same sealed envelopes, under a statement of its own for the new space.
/// The recipients are asked again before it goes out. Whether there was something to give again.
async fn give_again(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    created: &mut Record,
) -> Result<bool> {
    let sdk = endpoint.endpoint();
    let Some(there) = sdk
        .retired_destination(created.space)
        .await
        .map_err(domain)?
    else {
        return Ok(false);
    };
    // The count of a sequenced one is in the old space's log, sealed to that group's key.
    let counted = created.policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced;
    let (Some(payload), Some(authority), false) =
        (&mut created.payload, &created.authority, counted)
    else {
        return Ok(false);
    };
    // First the custodian, which takes nobody's word for the new space but the members' votes.
    if !rtk_sdk::secret_driver::follow_space(
        sdk,
        &crate::secret_register::Transport(custodian),
        there,
    )
    .await
    .map_err(crate::secret_reception::feed_error)?
    {
        return Err(Error::refused(
            Outcome::PolicyInputStale,
            "this device holds no signed list of who could vote for the new space, so its secrets have to be given again by hand",
        ));
    }
    let stated = authority.statement.clone();
    let authority = sdk
        .sign_onward_authority(
            stated.nonce,
            stated.generation,
            there,
            stated.origin,
            stated.root,
            stated.onward,
        )
        .await
        .map_err(domain)?;
    payload.authority = Some(authority.clone());
    created.authority = Some(authority);
    created.space = there;
    created.outbox = None;
    secret_state::save(&context.state_dir, created)?;
    Ok(true)
}

async fn settle_created(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    handle: SecretHandleId,
    told: &mut Told,
    pending: &mut BTreeMap<SpaceId, Vec<SecretHandleId>>,
) -> Result<()> {
    // Judged under the lock: a rotation replaces the record.
    let _write = secret_state::lock(handle).await;
    let state = &context.state_dir;
    if secret_state::load_end(state, handle)?.is_some() {
        return Ok(());
    }
    let mut created = match secret_state::load(state, handle) {
        Ok(created) => created,
        Err(error) if error.outcome() == Outcome::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    // An upload can lapse without ever having an active envelope or a message.
    // Keep the proposal's generation as the high-water mark until it is replaced.
    let now = endpoint.endpoint().now();
    if let Some(rotation) = secret_state::load_rotation(state, handle)?
        && rotation.exchanging.is_none()
        && rotation.rotation_lapsed(now)
        && told.insert((handle, Word::Lapsed(rotation.policy.generation)))
    {
        finish_import(custodian, &rotation).await?;
    }
    if created.payload.is_none() && created.outbox.is_none() && created.activation.is_none() {
        // A drop-box proposal may be renewed until the policy expires.
        if created.policy.expires <= now
            && created.exchanging.is_none()
            && told.insert((handle, Word::Lapsed(created.policy.generation)))
        {
            finish_import(custodian, &created).await?;
        }
        return Ok(());
    }
    let standing = endpoint
        .endpoint()
        .secret_standing(created.gift()?)
        .await
        .map_err(domain)?;
    if !matches!(standing, SecretStanding::Ended(_))
        && give_again(context, endpoint, custodian, &mut created).await?
    {
        pending.entry(created.space).or_default().push(handle);
        return Ok(());
    }
    match standing {
        // Its message was burned in another way than here, or another device of this principal
        // revoked it.
        SecretStanding::Ended(reason @ (SecretEnd::Burned | SecretEnd::Revoked { .. })) => {
            let burned = !matches!(reason, SecretEnd::Revoked { burned: false });
            let (end, stopped) = end_here(context, created.space, handle, burned).await?;
            if end.published.is_none() {
                pending.entry(created.space).or_default().push(handle);
            }
            stopped?;
        }
        SecretStanding::Ended(SecretEnd::Expired | SecretEnd::Replaced) => {
            let dropped = drop_created(context, &mut created).await;
            retire(custodian, handle, created.policy.generation, told).await?;
            dropped?;
        }
        // This device may come back into the space, and what it made itself is still its own.
        SecretStanding::Ended(SecretEnd::Outside | SecretEnd::CreatorAway) => {}
        SecretStanding::Stands { .. } | SecretStanding::Unknown => {
            if (created.outbox.is_none() || lapsed(endpoint.endpoint(), &created).await?)
                && told.insert((handle, Word::Asked))
            {
                pending.entry(created.space).or_default().push(handle);
            }
        }
    }
    Ok(())
}

async fn settle_end(
    context: &DispatchContext,
    custodian: &CustodianPeer,
    handle: SecretHandleId,
    known: &End,
    told: &mut Told,
) -> Result<()> {
    // Also where the broker answered already: a stop right after the end was written leaves an
    // endpoint that still vouches for the secret.
    let dropped = drop_envelopes(context, handle).await;
    // Local erasure and the custodian's end do not depend on successful publication.
    let burned = known.burned || matches!(dropped, Ok(true));
    let closed = close(custodian, handle, burned, told).await;
    let withdrawn = (handle, Word::Withdrawn);
    if !told.contains(&withdrawn) {
        context
            .endpoint()?
            .endpoint()
            .withdraw_secret(known.space, handle, None)
            .await
            .map_err(domain)?;
        told.insert(withdrawn);
    }
    dropped.and(closed)
}

/// What to tell a person of an end that the device which made the secret has not confirmed.
pub(crate) fn unconfirmed(gift: &SecretGift) -> String {
    format!(
        "Device {}, which made the secret, has not confirmed its end yet: once it is online, `rtk secret revoke` says whether it has. A server that hides the end could let others go on using the secret until {}. To be certain now, or if that device is lost, change the credential at the service that issued it.",
        gift.device,
        gift.expires.rfc3339()
    )
}

/// End this principal's secret whose newest generation `message` gave, after its burn
/// was confirmed (§7.11): the end reaches also a holder that never read the message. Returns the secret where
/// another device made it and has not confirmed the end.
pub(crate) async fn burning(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<Option<SecretGift>> {
    let Some(gift) = endpoint
        .endpoint()
        .secret_ended_by_burning(message)
        .await
        .map_err(domain)?
    else {
        return Ok(None);
    };
    let write = secret_state::lock(gift.handle).await;
    // The next generation may be installed here and not sent yet.
    match secret_state::load(&context.state_dir, gift.handle) {
        Ok(record) if record.policy.generation > gift.generation => return Ok(None),
        Err(error) if error.outcome() != Outcome::NotFound => return Err(error),
        _ => {}
    }
    // The notice reader may have won the handle lock before the reply.
    if !secret_state::load_end(&context.state_dir, gift.handle)?
        .is_some_and(|known| known.burned && known.published.is_some())
    {
        end(context, gift.space, gift.handle, true)
            .await?
            .published?;
    }
    // Waiting for the other device holds up nobody.
    drop(write);
    Ok((!confirmed_by_maker(endpoint, gift).await?).then_some(gift))
}

/// The secrets in `space` this principal ended whose end is not published yet: a departure that
/// could not publish them is asked for again.
pub(crate) fn ending_in(
    context: &DispatchContext,
    space: SpaceId,
) -> Result<BTreeSet<SecretHandleId>> {
    let mut handles = BTreeSet::new();
    for entry in secret_state::all_ends(&context.state_dir) {
        let (handle, end) = entry?;
        if end.space == space && end.published.is_none() {
            handles.insert(handle);
        }
    }
    Ok(handles)
}

/// The secrets here that stand now, each with its generation, once every end known here reached
/// the custodian: what a backup of its custody may hold.
pub(crate) async fn standing_here(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    omitted: &mut BTreeSet<SecretHandleId>,
) -> Result<BTreeSet<(SecretHandleId, Generation)>> {
    let client = endpoint.sequencer().await?;
    client.refresh_authority().await.map_err(domain)?;
    if let Err(error) = settle(context, endpoint, custodian, &mut Told::new()).await {
        note!(
            Warn,
            Step::Custodian,
            "ended secrets wait before a custody backup",
            outcome = error.outcome()
        );
    }
    let state = &context.state_dir;
    let mut stands = BTreeSet::new();
    let created = secret_state::created(state).map(|entry| (entry, true));
    let received = secret_state::received(state).map(|entry| (entry, false));
    for (entry, own) in created.chain(received) {
        // A directory failure is not attributable to a single handle.
        let handle = entry?;
        let assess = async {
            let gift = if own {
                let record = secret_state::load(state, handle)?;
                record
                    .payload
                    .is_some()
                    .then(|| record.gift())
                    .transpose()?
            } else {
                secret_state::load_received(state, handle)?
                    .filter(|record| record.payload.is_some())
                    .map(|record| record.gift)
            };
            let Some(gift) = gift else { return Ok(None) };
            if gift.handle != handle || secret_state::load_end(state, handle)?.is_some() {
                return Ok(None);
            }
            match standing(endpoint, gift).await? {
                SecretStanding::Stands { .. } => Ok(Some(gift.generation)),
                SecretStanding::Ended(_) => Ok(None),
                SecretStanding::Unknown => {
                    Err(Error::refused(Outcome::PolicyInputStale, "secret standing"))
                }
            }
        };
        match assess.await {
            Ok(Some(generation)) => {
                stands.insert((handle, generation));
            }
            Ok(None) => {}
            Err(error) => {
                note!(
                    Warn,
                    Step::Custodian,
                    "a secret is left out of a custody backup: whether it stands is not known",
                    handle,
                    outcome = error.outcome()
                );
                omitted.insert(handle);
            }
        }
    }
    // A second copy must not vouch for a handle with unreadable state.
    stands.retain(|(handle, _)| !omitted.contains(handle));
    Ok(stands)
}

/// Erase this daemon's copies (§8.5). Once the policy expires, even a previously
/// revoked handle must also lose the envelope in custody.
async fn drop_envelopes(context: &DispatchContext, handle: SecretHandleId) -> Result<bool> {
    let state = &context.state_dir;
    let _write = secret_state::lock(handle).await;
    let rotation = secret_state::remove_rotation(state, handle);
    let now = context.endpoint()?.endpoint().now();
    let received = async {
        let record = secret_state::load_received(state, handle)?;
        let Some(mut record) = record else {
            return Ok(false);
        };
        drop_received(context, &mut record).await?;
        Ok::<_, Error>(record.policy.expires <= now)
    }
    .await;
    let created = match secret_state::load(state, handle) {
        Ok(mut record) => drop_created(context, &mut record)
            .await
            .map(|()| record.policy.expires <= now),
        Err(error) if error.outcome() == Outcome::NotFound => Ok(false),
        Err(error) => Err(error),
    };
    rotation?;
    let (received, created) = (received?, created?);
    Ok(received || created)
}

/// Delete all sealed copies of this generation before attempting any outstanding post.
/// The signed obligation survives even a crash between erasure and durable enqueue.
async fn drop_created(context: &DispatchContext, record: &mut Record) -> Result<()> {
    if record.payload.is_some() || record.disclosure.revealed.is_some() {
        secret_state::clear_staging(&context.state_dir);
        record.payload = None;
        record.disclosure.revealed = None;
        secret_state::save(&context.state_dir, record)?;
    }
    if let Some(ledger) = &record.disclosure.pending_ledger {
        crate::ops::secret::queue_ledger(context.endpoint()?.endpoint(), record.space, ledger)
            .await?;
        record.disclosure.pending_ledger = None;
        secret_state::save(&context.state_dir, record)?;
    }
    Ok(())
}

async fn drop_received(
    context: &DispatchContext,
    received: &mut secret_state::Received,
) -> Result<()> {
    if received.payload.take().is_some() || received.disclosure.revealed.is_some() {
        secret_state::clear_staging(&context.state_dir);
        received.disclosure.revealed = None;
        secret_state::save_received(&context.state_dir, received)?;
    }
    if let Some(ledger) = &received.disclosure.pending_ledger {
        crate::ops::secret::queue_ledger(
            context.endpoint()?.endpoint(),
            received.facts.space,
            ledger,
        )
        .await?;
        received.disclosure.pending_ledger = None;
        secret_state::save_received(&context.state_dir, received)?;
    }
    Ok(())
}

/// Pass on what the creator's custodian said of values that this one replaced.
async fn confirm_ends(
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    gift: rtk_sdk::SecretGift,
    told: &mut Told,
) -> Result<()> {
    let said = endpoint
        .endpoint()
        .issuer_confirmed(gift)
        .await
        .map_err(domain)?;
    for (entry, key) in said {
        let Some(scope) = entry.statement.scope else {
            continue;
        };
        let word = (gift.handle, Word::Confirmed(scope.generation));
        if told.contains(&word) {
            continue;
        }
        let entry = Box::new(entry);
        tell(custodian, GateCall::IssuerConfirmed { entry, key }).await?;
        told.insert(word);
    }
    Ok(())
}

async fn settle_received(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    handle: SecretHandleId,
    told: &mut Told,
) -> Result<()> {
    let _write = secret_state::lock(handle).await;
    let state = &context.state_dir;
    let Some(mut received) = secret_state::load_received(state, handle)? else {
        return Ok(());
    };
    if secret_state::load_end(state, handle)?.is_some() {
        return Ok(());
    }
    let generation = received.gift.generation;
    let standing = endpoint
        .endpoint()
        .secret_standing(received.gift)
        .await
        .map_err(domain)?;
    match standing {
        SecretStanding::Unknown => Ok(()),
        SecretStanding::Ended(end) => {
            let dropped = drop_received(context, &mut received).await;
            match end {
                SecretEnd::Revoked { burned } => close(custodian, handle, burned, told).await,
                _ => retire(custodian, handle, generation, told).await,
            }?;
            dropped
        }
        // A custodian restored from before it took this one in gets it again.
        SecretStanding::Stands { .. } => {
            confirm_ends(endpoint, custodian, received.gift, told).await?;
            let Some(payload) = received.payload.as_ref().filter(|_| received.accepted) else {
                return Ok(());
            };
            if crate::secret_reception::at_first_use(endpoint, custodian, received.gift.creator)
                || !told.insert((handle, Word::Holds(generation)))
            {
                return Ok(());
            }
            let holds = match custodian.gate(GateCall::Explain { handle }).await? {
                GateAnswer::Explained(held) => held.policy.generation >= generation,
                GateAnswer::Refused(Outcome::NotFound) => false,
                GateAnswer::Refused(outcome) => {
                    return Err(Error::refused(outcome, "custodian inventory"));
                }
                _ => return Err(Error::malformed("custodian handle reply")),
            };
            if holds {
                return Ok(());
            }
            let payload = payload.clone();
            received.refresh_standing(endpoint.endpoint()).await?;
            match crate::secret_reception::take_in(
                context,
                endpoint,
                custodian,
                payload,
                received.facts.clone(),
            )
            .await?
            {
                GateAnswer::Accepted(_) => Ok(()),
                // It lost what was spent of the secret with its store, and gives nothing back.
                GateAnswer::Refused(Outcome::SecretBudgetExhausted) => {
                    drop_received(context, &mut received).await
                }
                GateAnswer::Refused(outcome) => {
                    Err(Error::refused(outcome, "this device's custodian"))
                }
                _ => Err(Error::malformed("custodian acceptance reply")),
            }
        }
    }
}

/// Close `handle` at the custodian for good, as its creator did.
async fn close(
    custodian: &CustodianPeer,
    handle: SecretHandleId,
    burned: bool,
    told: &mut Told,
) -> Result<()> {
    let word = (handle, Word::Closed { burned });
    if told.contains(&word) {
        return Ok(());
    }
    tell(custodian, closing(handle, burned)).await?;
    told.insert(word);
    Ok(())
}

/// Delete the envelope of a generation that is over here, and leave the handle open.
async fn retire(
    custodian: &CustodianPeer,
    handle: SecretHandleId,
    generation: Generation,
    told: &mut Told,
) -> Result<()> {
    let word = (handle, Word::Retired(generation));
    if told.contains(&word) {
        return Ok(());
    }
    tell(custodian, GateCall::Retire { handle, generation }).await?;
    told.insert(word);
    Ok(())
}

/// What the views say of a secret's end.
pub(crate) struct Note {
    /// It is over on this device, rather than only on those it was given to.
    pub over: bool,
    pub text: String,
}
impl Note {
    fn over(text: impl Into<String>) -> Option<Self> {
        Some(Self {
            over: true,
            text: text.into(),
        })
    }
}

/// What is known here of the end of `handle`, where it has one.
pub(crate) async fn note(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    handle: SecretHandleId,
) -> Result<Option<Note>> {
    let state = &context.state_dir;
    if let Some(end) = secret_state::load_end(state, handle)? {
        return Ok(Note::over(match end.published {
            Some(_) => "ended by you here, published by the server",
            None => "ended by you on this device; not published to other devices yet",
        }));
    }
    let sdk = endpoint.endpoint();
    let mut lost = false;
    let (gift, given_elsewhere) = match secret_state::load(state, handle) {
        Ok(record) => (record.gift()?, elsewhere(endpoint, &record)),
        Err(error) if error.outcome() == Outcome::NotFound => {
            match secret_state::load_received(state, handle)? {
                Some(received) => {
                    lost = received.accepted && received.payload.is_none();
                    (received.gift, false)
                }
                None => return Ok(None),
            }
        }
        Err(error) => return Err(error),
    };
    let why = match sdk.secret_standing(gift).await.map_err(domain)? {
        SecretStanding::Ended(SecretEnd::Revoked { burned: true }) => {
            "its creator revoked it and its message was deleted"
        }
        SecretStanding::Ended(SecretEnd::Revoked { burned: false }) => "its creator revoked it",
        SecretStanding::Ended(SecretEnd::Replaced) => "its creator replaced this value",
        SecretStanding::Ended(SecretEnd::Burned) => "its message was burned",
        SecretStanding::Ended(SecretEnd::Expired) => "it expired",
        SecretStanding::Ended(SecretEnd::CreatorAway) => "the device that gave it left the space",
        SecretStanding::Ended(SecretEnd::Outside) => "this device is not in its space",
        SecretStanding::Stands { .. } | SecretStanding::Unknown if lost => {
            "this device's custodian was restored and no longer knows how often it was used"
        }
        SecretStanding::Stands { .. } | SecretStanding::Unknown => {
            let copies_ended = given_elsewhere
                && !sdk
                    .secret_maker_stayed(gift.space, gift.after)
                    .await
                    .map_err(domain)?;
            return Ok(copies_ended.then(|| Note {
                over: false,
                text: "ended for everybody you gave it to, since this device left the space and came back; give it again as a new secret".to_owned(),
            }));
        }
    };
    Ok(Note::over(if gift.creator == endpoint.principal() {
        format!("ended: {why}")
    } else {
        format!("ended: {why}; ask {} to give it again", gift.creator)
    }))
}
