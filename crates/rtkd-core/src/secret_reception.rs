//! Receiving a secret sealed to this device's custodian (PRD §7.11 S1 and S2 sequences, "Import
//! from another device", §4.7): what the endpoint checks before the custodian is handed the
//! message, and what ends it there again.
//!
//! The endpoint supplies only what identity and KT say: whose the policy issuer is, the statement
//! keys of the custodians the policies name, and who confirmed the activation. The custodian
//! verifies every signature those keys made and opens the envelope; no value reaches this
//! process. The recipient's own token issuer is made here and pinned with the acceptance.
//!
//! A delivery keeps the creator's message as its root. The relayer's
//! signed transfer accounts for the child slice. [`rtk_sdk::SecretStanding`]
//! decides whether it still stands here and at every use. How its end reaches the
//! custodian is in [`crate::secret_ends`]. The same round keeps this device's word on what it gave
//! itself ([`rtk_sdk::Endpoint::vouch_for_secrets`]).
use crate::custody::CustodianPeer;
use crate::endpoint::EndpointRuntime;
use crate::ops::{DispatchContext, domain};
use crate::secret_state::{self, Received};
use crate::{Error, Result};
use futures::StreamExt;
use rtk_custodian::protocol::{GateAnswer, GateCall};
use rtk_env::log::{Step, note};
use rtk_sdk::SecretGift;
use rtk_types::{CustodianClass, HasOutcome, MessageRef, Outcome, PrincipalId, SecretHandleId};
use std::sync::Arc;
use std::time::Duration;

/// How often revocations and burns are carried to the custodian without a change to wake for.
const ROUND: Duration = Duration::from_secs(30);
/// How soon an agent made while the daemon runs has its secrets kept too.
const NEW_AGENTS: Duration = Duration::from_secs(2);

impl DispatchContext {
    /// Keep the secrets of every agent of this installation, each with its own records, in line
    /// with the custodian they share.
    pub async fn run_secret_reception(self: Arc<Self>) {
        let stop = self.lifecycle.shutdown.clone();
        let mut agents = tokio::task::JoinSet::new();
        if self.lifecycle.custody_failure().is_some()
            && let (Some(peer), Some(endpoint)) = (self.custodian.clone(), self.endpoint.clone())
        {
            let lifecycle = self.lifecycle.clone();
            agents.spawn(async move {
                while lifecycle.custody_failure().is_some() {
                    tokio::select! {
                        () = lifecycle.shutdown.cancelled() => break,
                        () = tokio::time::sleep(NEW_AGENTS) => {}
                    }
                    lifecycle.prepare_custody(&peer, &endpoint).await;
                }
            });
        }
        agents.spawn(self.clone().keep_secrets());
        let mut kept = std::collections::BTreeSet::new();
        while !stop.is_cancelled() {
            for (endpoint, state_dir) in self.agents.bindings().await {
                if kept.insert(endpoint.device()) {
                    agents.spawn(Arc::new(self.acting_as(endpoint, state_dir)).keep_secrets());
                }
            }
            tokio::select! {
                () = stop.cancelled() => break,
                () = tokio::time::sleep(NEW_AGENTS) => {}
            }
        }
        while let Some(ended) = agents.join_next().await {
            if let Err(error) = ended {
                note!(
                    Error,
                    Step::Reception,
                    "an agent's secrets were not kept to the end",
                    panicked = error.is_panic()
                );
            }
        }
    }

    /// Hand every secret sealed to this endpoint over to the custodian as it arrives, and end those
    /// whose handle was revoked or whose message burned.
    async fn keep_secrets(self: Arc<Self>) {
        let stop = self.lifecycle.shutdown.clone();
        let (Some(endpoint), Some(custodian)) = (self.endpoint.clone(), self.custodian.clone())
        else {
            return;
        };
        // One refresh pass per endpoint at a time. The broker can take
        // as long as it needs without delaying a locally known end.
        let feeds = async {
            loop {
                if let Err(error) = refresh(&self, &endpoint).await {
                    note!(
                        Debug,
                        Step::Reception,
                        "the revocation feed waits",
                        retry = ROUND,
                        outcome = error.outcome()
                    );
                }
                refresh_held(&self, &endpoint, &custodian).await;
                tokio::time::sleep(ROUND).await;
            }
        };
        // Delivery repair and acceptance can also wait on a remote
        // authority. Keep their wakeups independent of local retirement.
        let receiving = async {
            let mut changes = endpoint.endpoint().changes();
            let mut certified = false;
            let mut tried = Tried::new();
            let mut refreshed: Option<tokio::time::Instant> = None;
            while !stop.is_cancelled() {
                // The custodian's key and class can change while it runs.
                let round = refreshed.is_none_or(|at| at.elapsed() >= ROUND);
                if !certified || round {
                    certified = state_custodian(&self, &endpoint, &custodian).await;
                }
                if round {
                    refreshed = Some(tokio::time::Instant::now());
                }
                let (repair, receipt) = tokio::join!(
                    repair_deliveries(&endpoint, &custodian, round),
                    receive(&self, &endpoint, &custodian, &mut tried)
                );
                if let Err(error) = repair {
                    note!(
                        Warn,
                        Step::Reception,
                        "delivery repair waits",
                        retry = ROUND,
                        outcome = error.outcome()
                    );
                }
                if let Err(error) = receipt {
                    note!(
                        Warn,
                        Step::Reception,
                        "received secrets wait",
                        retry = ROUND,
                        outcome = error.outcome()
                    );
                }
                tokio::select! {
                    () = stop.cancelled() => break,
                    changed = changes.changed() => if changed.is_err() { break; },
                    () = next_round(refreshed) => {}
                }
            }
        };
        let keeping = async {
            let mut changes = endpoint.endpoint().changes();
            let mut told = crate::secret_ends::Told::new();
            let mut child = None;
            let mut refreshed: Option<tokio::time::Instant> = None;
            while !stop.is_cancelled() {
                let current = match &custodian {
                    crate::custody::CustodianPeer::Local(role) => Some(role.state()),
                    #[allow(unreachable_patterns)]
                    _ => None,
                };
                if current != child || refreshed.is_none_or(|at| at.elapsed() >= ROUND) {
                    refreshed = Some(tokio::time::Instant::now());
                    crate::secret_ends::next_round(
                        &mut told,
                        current == child
                            && matches!(
                                current,
                                Some(crate::supervisor::RoleState::Running { .. })
                            ),
                    );
                    child = current;
                }
                if let Err(error) =
                    crate::secret_ends::settle(&self, &endpoint, &custodian, &mut told).await
                {
                    note!(
                        Warn,
                        Step::Reception,
                        "ended secrets wait",
                        retry = ROUND,
                        outcome = error.outcome()
                    );
                }
                if let Err(error) = drain_uses(&endpoint, &custodian).await {
                    note!(
                        Warn,
                        Step::Reception,
                        "use ledger publication waits",
                        retry = ROUND,
                        outcome = error.outcome()
                    );
                }
                // After that, so that it vouches for nothing this daemon knows to be over.
                if let Err(error) = endpoint.endpoint().vouch_for_secrets().await {
                    note!(
                        Warn,
                        Step::Reception,
                        "the word on given secrets waits",
                        retry = ROUND,
                        outcome = error.outcome()
                    );
                }
                tokio::select! {
                    () = stop.cancelled() => break,
                    changed = changes.changed() => if changed.is_err() { break; },
                    () = next_round(refreshed) => {}
                }
            }
        };
        // Dropping the read loop leaves each custodian-owned cursor at
        // its last committed page. The next pass resumes from there.
        tokio::select! {
            _ = async { tokio::join!(keeping, Box::pin(receiving)) } => {},
            () = feeds => {},
        }
    }
}

/// The end of the round that began at `at`. A change that wakes the loop in between moves it no
/// further away.
async fn next_round(at: Option<tokio::time::Instant>) {
    let at = at.unwrap_or_else(tokio::time::Instant::now);
    tokio::time::sleep_until(at + ROUND).await;
}

/// A lost reply leaves the same duty as a crash before enqueue. The signed
/// scope survives revocation. Queueing is idempotent across a lost acknowledgment.
pub(crate) async fn drain_uses(runtime: &EndpointRuntime, custodian: &CustodianPeer) -> Result<()> {
    let identity = custodian.describe().await?.identity;
    rtk_sdk::secret_driver::drain_uses(
        runtime.endpoint(),
        custodian,
        runtime.principal(),
        identity.statement_key,
    )
    .await
    .map_err(domain)
}

impl rtk_sdk::secret_driver::Gate for CustodianPeer {
    async fn ask(&self, call: GateCall) -> rtk_sdk::Result<GateAnswer> {
        self.gate(call).await.map_err(|e| e.outcome().into())
    }
}

/// Certify a managed or remote custodian for this principal's KT entry, at the class it earns
/// toward any caller (§4.1, §17.5). An installed one is certified for the installation's own
/// principal each maintenance round, where its construction is checked, and the class that is then
/// in force is stated here for its other agents.
async fn state_custodian(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
) -> bool {
    let stated = async {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        let confined = context.lifecycle.confinement.get();
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(peer) = confined
            && context.agents.installation_of(endpoint).await.is_none()
        {
            return peer.certify(endpoint.endpoint()).await;
        }
        let info = custodian.describe().await?;
        // What a remote one earns shows in its answer.
        let class = match custodian.published_class() {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Some(_) if let Some(peer) = confined => peer.class().await,
            Some(class) => class,
            None if context.agents.installation_of(endpoint).await.is_none() => return Ok(()),
            None => context.current_classes().await.custodian,
        };
        let statement = &info.conformance.statement;
        endpoint
            .endpoint()
            .certify_custodian(
                info.identity.custodian_key,
                info.identity.statement_key,
                info.identity.earlier.clone(),
                class,
                statement.digest().map_err(domain)?,
            )
            .await
            .map_err(domain)
    };
    match stated.await {
        Ok(()) => true,
        Err(error) => {
            let error: Error = error;
            note!(
                Warn,
                Step::Custodian,
                "this device's custodian is not certified",
                outcome = error.outcome()
            );
            false
        }
    }
}

use rtk_sdk::secret_driver::waits;

/// When a carried gift was tried last, and whether its giver's word was there.
type Tried = std::collections::BTreeMap<MessageRef, (tokio::time::Instant, bool)>;

/// Whether what others sent waits for this custodian's class. An ordinary install that never stated
/// one refuses instead, so that the sender learns it.
async fn withheld(context: &DispatchContext, custodian: &CustodianPeer) -> bool {
    if matches!(custodian, CustodianPeer::Local(_)) {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(peer) = context.lifecycle.confinement.get() {
            return peer.awaits().await;
        }
        return false;
    }
    context.current_classes().await.custodian == CustodianClass::Sc3
}

/// Maintain order within a space without serializing independent partners.
/// These futures are owned by the reception loop and dropped on shutdown.
async fn by_space<T, F, Fut>(items: impl IntoIterator<Item = (rtk_types::SpaceId, T)>, work: F)
where
    F: Fn(T) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut groups = std::collections::BTreeMap::<_, Vec<T>>::new();
    for (space, item) in items {
        groups.entry(space).or_default().push(item);
    }
    futures::stream::iter(groups)
        .for_each_concurrent(8, |(space, items)| {
            let work = &work;
            async move {
                for item in items {
                    if let Err(error) = work(item).await {
                        note!(
                            Warn,
                            Step::Reception,
                            "secret upkeep waits",
                            space,
                            outcome = error.outcome()
                        );
                    }
                }
            }
        })
        .await;
}

/// Requests survive a restart. A missing original is an answer, while
/// refreshing the device's certificate or the feed can be retried.
async fn repair_deliveries(
    endpoint: &EndpointRuntime,
    peer: &CustodianPeer,
    round: bool,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    let requests = sdk.secret_delivery_requests().await.map_err(domain)?;
    // The identity journal and feed can still predate the new key.
    // Rate-limit refresh independently of wakes from our own writes.
    if round
        && requests.iter().any(|r| r.next.is_some())
        && let Ok(client) = endpoint.sequencer().await
    {
        for read in [
            client.refresh_authority().await.map(drop),
            sdk.sync_member_identities(&client).await.map(drop),
        ] {
            if let Err(error) = read {
                note!(
                    Debug,
                    Step::Reception,
                    "what a repair of deliveries rests on was not read again",
                    outcome = error.outcome()
                );
            }
        }
    }
    by_space(requests.into_iter().map(|r| (r.gift.space, r)), |request| {
        repair_one(endpoint, peer, request)
    })
    .await;
    Ok(())
}

async fn repair_one(
    endpoint: &EndpointRuntime,
    peer: &CustodianPeer,
    request: rtk_sdk::SecretDeliveryRequest,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    super::ops::secret::require_native(endpoint)?;
    let id = request.id;
    let Some(next) = request.next else {
        let Some(receipt) = request.receipt else {
            return Ok(());
        };
        let proof = if peer.stands_apart() {
            let proof = crate::ops::secret::recipients::evidence(
                endpoint,
                request.recipient,
                request.device,
            )
            .await;
            match proof {
                Ok(proof) => Some(Box::new(proof)),
                Err(error) => {
                    note!(
                        Debug,
                        Step::Reception,
                        "a receipt waits: the log shows no evidence for its device yet",
                        device = request.device,
                        outcome = error.outcome()
                    );
                    return Ok(());
                }
            }
        } else {
            None
        };
        if let Err(error) =
            crate::secret_ends::tell(peer, GateCall::Delivered { receipt, proof }).await
        {
            note!(
                Debug,
                Step::Custodian,
                "the custodian did not take a receipt yet",
                device = request.device,
                outcome = error.outcome()
            );
            return Ok(());
        }
        sdk.forget_secret_delivery(id).await.map_err(domain)?;
        return Ok(());
    };
    let replacement = async {
        let payload = match sdk.outgoing_secret(&request).await {
            Ok(payload) => payload,
            Err(error) if error.outcome() == Outcome::NotFound => return Ok(None),
            Err(error) => return Err(domain(error)),
        };
        if matches!(
            sdk.secret_standing(request.gift).await.map_err(domain)?,
            rtk_sdk::SecretStanding::Ended(_)
        ) {
            return Ok(None);
        }
        sdk.require_secret_standing(request.gift)
            .await
            .map_err(domain)?;
        let source = endpoint.kt_reader().await.ok();
        let recipient = sdk
            .delivery_recipient(&request, source.as_ref())
            .await
            .map_err(domain)?;
        if recipient.custodian_key != next
            || sdk
                .custodian_statement_key(request.recipient, request.previous, source.as_ref())
                .await
                .map_err(domain)?
                != recipient.statement_key
        {
            return Err(Error::refused(
                Outcome::PolicyInputStale,
                "the new custodian certificate is not current",
            ));
        }
        if request.recipient != request.gift.creator {
            let bundle = rtk_custodian::PolicyBundle::decode(&payload.policy).map_err(domain)?;
            crate::ops::secret::recipients::floor(&bundle.policy, &recipient)?;
        }
        let proof = if peer.stands_apart() {
            Some(Box::new(
                crate::ops::secret::recipients::evidence(
                    endpoint,
                    request.recipient,
                    request.device,
                )
                .await?,
            ))
        } else {
            None
        };
        match peer.gate(GateCall::Redeliver { id, next, proof }).await? {
            GateAnswer::Redelivered(envelope) => Ok(Some(envelope)),
            GateAnswer::Refused(Outcome::NotFound) => Ok(None),
            GateAnswer::Refused(outcome) => {
                Err(Error::refused(outcome, "repairing a secret envelope"))
            }
            _ => Err(Error::malformed("custodian redelivery reply")),
        }
    }
    .await;
    let envelope = match replacement {
        Ok(envelope) => envelope,
        // Even NotFound during identity or evidence lookup says nothing
        // about the saved copy. A negative reply is irreversible.
        Err(error) => {
            note!(
                Warn,
                Step::Reception,
                "sealing a gift again waits",
                handle = request.gift.handle,
                device = request.device,
                outcome = error.outcome()
            );
            return Ok(());
        }
    };
    if let Err(error) = sdk.answer_secret_delivery(request, envelope).await {
        note!(
            Warn,
            Step::Reception,
            "answer to a late delivery waits",
            outcome = error.outcome()
        );
    }
    Ok(())
}

async fn receive(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    tried: &mut Tried,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    let mut waiting = Vec::new();
    let mut seen = Tried::new();
    for given in sdk.received_secrets().await.map_err(domain)? {
        // Trying refreshes the feeds, and that wakes this loop. A carried gift can wait long for
        // its giver, so it is tried again when the giver's word came, and else once a round.
        if let Some(vouched) = sdk.carried_word(given.clone()).await.map_err(domain)? {
            let last = tried.get(&given.message);
            if let Some(&(at, before)) = last
                && before == vouched
                && at.elapsed() < ROUND
            {
                seen.insert(given.message, (at, before));
                continue;
            }
            seen.insert(given.message, (tokio::time::Instant::now(), vouched));
        }
        waiting.push(given);
    }
    *tried = seen;
    // A custodian apart from this user withholds its class after a start until KT was seen to
    // carry its statement. Until then it refuses every S2 secret, which says nothing of the
    // secret: they wait.
    if waiting.is_empty() || withheld(context, custodian).await {
        return Ok(());
    }
    by_space(waiting.into_iter().map(|g| (g.message.space, g)), |given| {
        receive_one(context, endpoint, custodian, given)
    })
    .await;
    Ok(())
}

async fn receive_one(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    given: rtk_sdk::GivenSecret,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    let message = given.message;
    // A confined cell accepts this gift on first use. Keep its receipt
    // pending until that acceptance is recorded.
    let unused = || -> Result<bool> {
        Ok(at_first_use(endpoint, custodian, given.gift.creator)
            && secret_state::load_received(&context.state_dir, given.gift.handle)?
                .is_some_and(|r| r.accepted && r.message == message && !r.facts.held_before))
    };
    // Decide from local state alone: refreshing the feeds reports a change of
    // the endpoint, which would start this round again at once.
    if unused()? {
        let standing = sdk.secret_standing(given.gift).await.map_err(domain)?;
        if matches!(standing, rtk_sdk::SecretStanding::Ended(_)) {
            sdk.secret_handed_over(message).await.map_err(domain)?;
        }
        return Ok(());
    }
    match accept(context, endpoint, custodian, given.gift, message).await {
        Ok(_) => {
            if unused()? {
                return Ok(());
            }
            let handle = given.gift.handle;
            sdk.secret_accepted(given).await.map_err(domain)?;
            note!(
                Info,
                Step::Reception,
                "a received secret is in custody",
                space = message.space,
                handle
            );
        }
        // Evidence or a peer that is not there now may be there at the next round.
        Err(error) if waits(&error.outcome()) => {
            note!(
                Info,
                Step::Reception,
                "a received secret waits for evidence or a peer",
                space = message.space,
                handle = given.gift.handle,
                outcome = error.outcome()
            );
            return Ok(());
        }
        Err(error) => {
            // The class can go while the secret is handed over, as when the custodian started
            // again with another build: that says nothing of the secret either.
            if error.outcome() == Outcome::UnsupportedForRecipient
                && withheld(context, custodian).await
            {
                note!(
                    Info,
                    Step::Reception,
                    "a received secret waits for its custodian",
                    space = message.space,
                    handle = given.gift.handle,
                    outcome = error.outcome()
                );
                return Ok(());
            }
            note!(
                Refused,
                Step::Reception,
                "a received secret was not taken",
                space = message.space,
                handle = given.gift.handle,
                outcome = error.outcome()
            );
            sdk.record_secret_refusal(message, error.outcome())
                .await
                .map_err(domain)?;
            // A refused copy must never retire a handle already in use.
            // Only clean up the exact interrupted handover.
            if !secret_state::load_received(&context.state_dir, given.gift.handle)?
                .is_some_and(|r| !r.accepted && r.message == message)
            {
                sdk.secret_handed_over(message).await.map_err(domain)?;
                return Ok(());
            }
            let (handle, generation) = (given.gift.handle, given.gift.generation);
            if let Err(error) =
                crate::secret_ends::tell(custodian, GateCall::Retire { handle, generation }).await
            {
                note!(
                    Info,
                    Step::Custodian,
                    "a refused secret waits for the custodian to retire it",
                    handle,
                    outcome = error.outcome()
                );
                return Ok(());
            }
            sdk.secret_handed_over(message).await.map_err(domain)?;
        }
    }
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    Ok(())
}

/// Verify one received secret as far as an endpoint can and hand it to the custodian. `given` is
/// what its message said when it was read.
async fn accept(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    given: SecretGift,
    message: MessageRef,
) -> Result<SecretHandleId> {
    super::ops::secret::require_native(endpoint)?;
    let sdk = endpoint.endpoint();
    endpoint
        .sequencer()
        .await?
        .refresh_secret_authority(message.space)
        .await
        .map_err(crate::secret_reception::feed_error)?;
    let identity = custodian.describe().await?.identity;
    let source = endpoint.kt_reader().await.ok();
    let rtk_sdk::secret_driver::Delivery {
        gift,
        policy,
        payload,
        mut facts,
        grants,
        sources,
    } = rtk_sdk::secret_driver::verify(sdk, identity.clone(), given, message, source.as_ref())
        .await
        .map_err(domain)?;
    #[cfg(feature = "test-support")]
    if message.space == gift.space && policy.depth > 0 {
        rtk_env::failpoint!("secret.relay.before_accept")
            .map_err(|_| Error::refused(Outcome::PolicyDenied, "relay acceptance"))?;
    }
    let handle = gift.handle;
    let _write = secret_state::lock(handle).await;
    secret_state::require_not_ended(&context.state_dir, handle)?;
    let held = secret_state::load_received(&context.state_dir, handle)?;
    // The same message again, or an older generation, changes nothing.
    let given_again = match &held {
        // Its creator gave it again in the space that took the place of the old one.
        Some(held) if held.gift.space != gift.space => {
            let place = sdk.retired_destination(held.gift.space).await;
            place.map_err(domain)? == Some(gift.space)
                && gift.generation == held.gift.generation
                && held.policy == policy
        }
        _ => false,
    };
    if let Some(held) = &held
        && held.accepted
        && gift.generation <= held.gift.generation
        && !given_again
    {
        if gift.generation == held.gift.generation && held.policy != policy {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "already holding a different share of this generation",
            ));
        }
        return Ok(handle);
    }
    if payload
        .envelopes
        .iter()
        .any(|e| e.custodian_key != identity.custodian_key)
    {
        if matches!(
            sdk.secret_standing(gift).await.map_err(domain)?,
            rtk_sdk::SecretStanding::Ended(_)
        ) {
            return Err(Error::refused(
                Outcome::SecretUseDenied { reason: None },
                "this gift ended before delivery",
            ));
        }
        sdk.request_secret_delivery(message, identity.custodian_key)
            .await
            .map_err(domain)?;
        note!(
            Warn,
            Step::Reception,
            "this gift reached a retired key. Its sender was asked to seal it again",
            space = message.space,
            handle
        );
        return Err(Error::refused(
            Outcome::PolicyInputStale,
            "waiting for the same gift at the new key",
        ));
    }
    crate::secret_ends::require_standing(endpoint, gift).await?;
    let keys = endpoint.policy_keys(true).await?;
    // A rotation keeps the issuer this recipient already uses for the handle, and an acceptance
    // that was cut off the one the custodian may have pinned.
    let (issuer, root) = match &held {
        Some(held) => (held.issuer.clone(), held.facts.recipient_root),
        None => {
            let (issuer, wrapped) = secret_state::new_issuer(keys.as_ref(), handle)?;
            (wrapped, Some(issuer.root().map_err(domain)?))
        }
    };
    facts.recipient_root = root;
    let mut received = Received {
        sources,
        disclosure: Default::default(),
        gift,
        message,
        accepted: false,
        policy,
        payload: Some(payload.clone()),
        facts: facts.clone(),
        grants,
        issuer,
    };
    let new = held.is_none();
    if !held.is_some_and(|held| held.accepted) {
        secret_state::save_received(&context.state_dir, &received)?;
    }
    if !at_first_use(endpoint, custodian, gift.creator) {
        match take_in(context, endpoint, custodian, payload, facts).await? {
            GateAnswer::Accepted(_) => {}
            GateAnswer::Refused(Outcome::DecryptFailed)
                if custodian.describe().await?.identity.custodian_key != identity.custodian_key =>
            {
                return Err(Error::refused(
                    Outcome::PolicyInputStale,
                    "the receiving key changed during handover",
                ));
            }
            GateAnswer::Refused(outcome) => {
                // An issuer kept from before may be the one the custodian has pinned.
                if new && !waits(&outcome) {
                    secret_state::remove_received(&context.state_dir, handle)?;
                }
                return Err(Error::refused(outcome, "this device's custodian"));
            }
            _ => return Err(Error::malformed("custodian acceptance reply")),
        }
    }
    rtk_env::failpoint!("secret.received.accepted")
        .map_err(|_| Error::refused(Outcome::Failed, "received secret"))?;
    received.accepted = true;
    received.facts.held_before = !at_first_use(endpoint, custodian, gift.creator);
    secret_state::save_received(&context.state_dir, &received)?;
    Ok(handle)
}

/// Hand a secret to `custodian`. One on an ordinary install takes S2 only in a cell that its keys are
/// kept from, which this daemon has while every agent of the account is confined (§17.5).
pub(crate) async fn take_in(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    payload: rtk_proto::SecretPayload,
    facts: rtk_custodian::protocol::AcceptFacts,
) -> Result<GateAnswer> {
    // A rotated generation names the server that the space has now.
    rtk_sdk::secret_driver::follow_space(
        endpoint.endpoint(),
        &crate::secret_register::Transport(custodian),
        facts.space,
    )
    .await
    .map_err(feed_error)?;
    let Some(confined) = context.confined().await else {
        return custodian.gate(GateCall::Accept { payload, facts }).await;
    };
    let key =
        rtk_crypto::SigningKey::generate(&mut rand_core::OsRng, rtk_crypto::KeyClass::Session);
    let until = endpoint
        .endpoint()
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(1));
    let (cell, _) = custodian
        .isolated_cell(
            confined,
            endpoint.principal(),
            key.verifying_key(),
            until,
            0,
        )
        .await?;
    let taken = custodian.accept_in_cell(payload, facts, cell).await;
    if let Err(error) = custodian.gate(GateCall::DestroyCell { cell }).await {
        note!(
            Debug,
            Step::CellPrepare,
            "the cell of a delivery ends by its time",
            outcome = error.outcome()
        );
    }
    match taken {
        Ok(handle) => Ok(GateAnswer::Accepted(handle)),
        Err(error) => Ok(GateAnswer::Refused(error.outcome())),
    }
}

/// Whether a secret of `creator`'s reaches this custodian only with its first use: one that runs as
/// this user takes it in for a use from a confined cell alone (`rtk run`), as for one created on
/// this device (§17.5).
pub(crate) fn at_first_use(
    endpoint: &EndpointRuntime,
    custodian: &CustodianPeer,
    creator: PrincipalId,
) -> bool {
    creator == endpoint.principal() && matches!(custodian, CustodianPeer::Local(_))
}

// Reuse the SDK's verified page loop. Only its request for a challenge
// differs during maintenance, where the custodian can defer a fresh one.
struct Scheduled<'a>(&'a CustodianPeer);
impl crate::bound_use::UseGate for Scheduled<'_> {
    async fn ask(&self, call: GateCall) -> Result<GateAnswer> {
        self.0
            .gate(match call {
                GateCall::Feed { handle } => GateCall::RefreshFeed { handle },
                call => call,
            })
            .await
    }
}

async fn refresh_held(context: &DispatchContext, endpoint: &EndpointRuntime, peer: &CustodianPeer) {
    let dir = &context.state_dir;
    let created = secret_state::created(dir).map(|id| -> Result<_> {
        let handle = id?;
        Ok(Some((
            secret_state::load(dir, handle)?.space,
            (handle, None),
        )))
    });
    let received = secret_state::received(dir).map(|id| {
        let handle = id?;
        Ok(secret_state::load_received(dir, handle)?.map(|r| {
            (
                r.facts.space,
                (handle, r.policy.carry_key.as_ref().map(|_| r.gift)),
            )
        }))
    });
    let mut held = Vec::new();
    for item in created.chain(received) {
        match item {
            Ok(Some(pair)) => held.push(pair),
            Ok(None) => {}
            Err(error) => note!(
                Warn,
                Step::Storage,
                "cannot read a secret awaiting a feed",
                outcome = error.outcome()
            ),
        }
    }
    held.sort_unstable_by_key(|(space, (handle, _))| (*space, *handle));
    held.dedup();
    let held = held
        .into_iter()
        .map(|(space, (handle, gift))| (space, (space, handle, gift)));
    by_space(held, |(space, handle, gift)| async move {
        if let Err(error) = carry_feed(endpoint, &Scheduled(peer), space, handle, gift).await
            && error.outcome() != Outcome::NotFound
        {
            note!(
                Info,
                Step::Reception,
                "a custodian journal page waits",
                space,
                handle,
                outcome = error.outcome()
            );
        }
        Ok(())
    })
    .await;
}

/// Neither an endpoint's own cursors nor its observation of an empty feed
/// count for the custodian. It supplies every continuation, including after
/// a lost response or a restart. A racing reader may have won that page.
pub(crate) async fn carry_feed(
    endpoint: &EndpointRuntime,
    peer: &impl crate::bound_use::UseGate,
    space: rtk_types::SpaceId,
    handle: SecretHandleId,
    gift: Option<SecretGift>,
) -> Result<()> {
    let gate = crate::secret_register::Transport(peer);
    rtk_sdk::secret_driver::tell_of_restore(endpoint.endpoint(), &gate)
        .await
        .map_err(domain)?;
    if let Some(gift) = gift {
        let proof = endpoint
            .endpoint()
            .carried_proof(gift)
            .await
            .map_err(feed_error)?;
        match peer.ask(GateCall::Standing(Box::new(proof))).await? {
            GateAnswer::Done => {}
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "creator's signed revocation check"));
            }
            _ => return Err(Error::malformed("gift standing reply")),
        }
    }
    let carry = || {
        rtk_sdk::secret_driver::carry_feed(&gate, handle, |query| async move {
            let broker = endpoint
                .sequencer_for(space)
                .await
                .map_err(|e| rtk_sdk::SdkError::from(e.outcome()))?;
            broker.custodian_feed(query).await
        })
    };
    let Err(error) = carry().await else {
        return Ok(());
    };
    if !rtk_sdk::secret_driver::may_have_moved(&error)
        || !rtk_sdk::secret_driver::follow_space(endpoint.endpoint(), &gate, space)
            .await
            .map_err(feed_error)?
    {
        return Err(feed_error(error));
    }
    carry().await.map_err(feed_error)
}

pub(crate) fn feed_error(error: rtk_sdk::SdkError) -> Error {
    if error.explanation().is_some() {
        return domain(error);
    }
    match error.outcome() {
        Outcome::PolicyInputStale => Error::refused(
            Outcome::PolicyInputStale,
            "the secret's revocation list could not be confirmed. Check the space server, the link to its partner and both clocks, then retry",
        ),
        Outcome::NotAdmitted => Error::refused(
            Outcome::NotAdmitted,
            "check space membership and the signed partner lists installed on this device and its custodian",
        ),
        _ => domain(error),
    }
}

/// How long a use waits for a server that this device has no connection to.
#[cfg(any(feature = "notify", feature = "egress-proxy"))]
const AWAY: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether this device has no connection to its server now. One that stopped at something it could
/// not apply is not away: what it holds back may be the end of a secret.
#[cfg(any(feature = "notify", feature = "egress-proxy"))]
async fn away(runtime: &EndpointRuntime) -> bool {
    use rtk_sdk::ClientStatus::{Connecting, Disconnected};
    matches!(
        runtime.broker_status().await,
        None | Some(Connecting | Disconnected(_))
    )
}

/// `read` what ended before a use of a secret. A use that acts on nothing outside and takes nothing
/// from a shared count goes on while the server is away, `None`, with what was read last: the
/// custodian refuses it once that is older than the secret allows. A shared count is spent only
/// there (§7.11 "Budgets").
#[cfg(any(feature = "notify", feature = "egress-proxy"))]
pub(crate) async fn read_for_use<T>(
    runtime: &EndpointRuntime,
    budget: rtk_secrets::budget::BudgetMode,
    effect: rtk_types::EffectClass,
    read: impl Future<Output = Result<T>>,
) -> Result<Option<T>> {
    let error = if away(runtime).await {
        match tokio::time::timeout(AWAY, read).await {
            Ok(Ok(read)) => return Ok(Some(read)),
            Ok(Err(error)) => error,
            Err(_) => Error::refused(
                Outcome::TargetUnavailable,
                "this device has no connection to the server of the secret's space",
            ),
        }
    } else {
        match read.await {
            Ok(read) => return Ok(Some(read)),
            Err(error) => error,
        }
    };
    if !away(runtime).await {
        return Err(error);
    }
    match (budget, effect) {
        (rtk_secrets::budget::BudgetMode::Sequenced, _) => Err(Error::refused(
            Outcome::SecretBudgetUnreachable,
            "the uses of this secret are counted in its space, whose server can't be reached",
        )),
        (_, rtk_types::EffectClass::E1) => Ok(None),
        _ => Err(error),
    }
}

/// Tell the secret's space of a use. What acted outside or took from a shared count is told before
/// the caller goes on. Any other use needs no server, so while that is away its record waits in the
/// durable outbox.
#[cfg(any(feature = "notify", feature = "egress-proxy"))]
pub(crate) async fn tell_use(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
    ledger: &rtk_proto::Signed<rtk_custodian::UseLedgerEntry>,
) -> Result<()> {
    let entry = &ledger.statement;
    let waits = entry.attempt.is_none()
        && !matches!(
            entry.stamp,
            Some(rtk_secrets::budget::SpendStamp::Sequenced { .. })
        );
    if waits && away(runtime).await {
        return crate::ops::secret::queue_ledger(runtime.endpoint(), space, ledger)
            .await
            .map(drop);
    }
    let client = runtime.sequencer().await?;
    match crate::ops::secret::post_ledger(runtime.endpoint(), &client, space, ledger).await {
        // Queued under its own key all the same.
        Err(_) if waits && away(runtime).await => {
            crate::ops::secret::queue_ledger(runtime.endpoint(), space, ledger)
                .await
                .map(drop)
        }
        told => told.map(drop),
    }
}

/// Read the revocation feed, where a received secret still counts on it, or this device's word on one
/// it gave.
async fn refresh(context: &DispatchContext, endpoint: &EndpointRuntime) -> Result<()> {
    if !secret_state::has_received_payload(&context.state_dir)?
        && !endpoint.endpoint().vouching_waits().await.map_err(domain)?
    {
        return Ok(());
    }
    endpoint
        .sequencer()
        .await?
        .refresh_authority()
        .await
        .map_err(domain)
}
