//! Endpoint-owned monetary slices, reservations and uncertainty retention (PRD §4.6 and §14.3).
//! These are local ledger allocations, intended for the credential proxy. Preparing a binding reserves a maximum; it never asserts a provider call happened. Only the proxy's authenticated provider channel may settle actual usage.
use crate::endpoint::{Ctx, Endpoint};
use crate::{Result, SdkError};
use rtk_delivery::{
    BudgetCommand as Command, BudgetId, BudgetLedger, BudgetSlot, BudgetView, CostInput,
    ModelCostBinding, PriceTable, ProviderModel,
};
use rtk_types::{AttemptId, HasOutcome, Outcome, RequestId};
const LEDGER: &str = "monetary-ledger";
type Tariff = (
    CostInput,
    Option<PriceTable>,
    Option<rtk_crypto::VerifyingKey>,
);
const REPORT: &str = "monetary-usage-report";
const PROVIDER: &str = "monetary-provider";
const PRICES: &str = "monetary-prices";
const BINDING: &str = "monetary-binding";
const RESERVATION: &str = "monetary-reservation";
const RETIRED: &str = "monetary-reservation-retired";
const BY_REQUEST: &str = "monetary-by-request";
const CANCELLED: &str = "monetary-provider-cancelled";
const STARTED: &str = "monetary-provider-started";
const ENDED: &str = "monetary-generation-ended";
const EXPORTED: &str = "monetary-space-slice";

#[derive(serde::Serialize, serde::Deserialize)]
struct Allocation {
    space: rtk_types::SpaceId,
    slice: BudgetLedger,
    generation: rtk_types::Generation,
}

const IN_FLIGHT: &str = "monetary-subtree-in-flight";

// Older ledgers have no counter. Reconstruct it on first admission from the durable
// projection before the new reservation is stored. A dispute is not proof of a stop.
fn outstanding(ctx: &Ctx<'_>, root: BudgetId) -> Result<u64> {
    let mut pending = vec![root];
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0_u64;
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            return Err(crate::store::corrupt("monetary slice cycle"));
        }
        if let Some(allocation) = ctx.tx.get::<Allocation>(EXPORTED, &id.0)? {
            count = count
                .checked_add(u64::from(allocation.slice.concurrency_cap()))
                .ok_or(Outcome::BudgetDenied)?;
            continue;
        }
        let ledger = load(ctx, id)?;
        pending.extend(ledger.children());
        for row in ledger.reservations() {
            if !ctx.tx.exists(ENDED, &reservation_key(id, row.id))? {
                count = count.checked_add(1).ok_or(Outcome::BudgetDenied)?;
            }
        }
    }
    Ok(count)
}

// In the reservation transaction, touch only the path to the root after migration.
// A failed ancestor check rolls back the entire path. Slices still own their money.
fn slots(ctx: &Ctx<'_>, id: BudgetId) -> Result<Vec<BudgetSlot>> {
    let mut path = Vec::new();
    let mut next = Some(id);
    let mut seen = std::collections::BTreeSet::new();
    while let Some(id) = next {
        if !seen.insert(id) {
            return Err(crate::store::corrupt("monetary parent cycle"));
        }
        let header: BudgetLedger = ctx.tx.get(LEDGER, &id.0)?.ok_or(Outcome::NotFound)?;
        next = header.parent();
        let used = match ctx.tx.get::<u64>(IN_FLIGHT, &id.0)? {
            Some(n) => n,
            None => outstanding(ctx, id)?,
        };
        path.push(BudgetSlot {
            ledger: id,
            used,
            cap: header.concurrency_cap(),
        });
    }
    Ok(path)
}

fn release_slot(ctx: &Ctx<'_>, id: BudgetId) -> Result<()> {
    for slot in slots(ctx, id)? {
        let remaining = slot
            .used
            .checked_sub(1)
            .ok_or_else(|| crate::store::corrupt("monetary concurrency underflow"))?;
        ctx.tx.put(IN_FLIGHT, &slot.ledger.0, &remaining)?;
    }
    Ok(())
}

/// How many budgets kept here spend through a credential Ratatoskr holds, of all of them (§14.3).
pub(crate) fn controlled(tx: &crate::store::Tx<'_>) -> Result<(usize, usize)> {
    let ledgers = tx.scan::<BudgetLedger>(LEDGER, &[])?;
    let controlled = ledgers
        .iter()
        .filter(|(_, ledger)| ledger.control() == rtk_delivery::CredentialControl::Controlled)
        .count();
    Ok((controlled, ledgers.len()))
}

fn load(ctx: &Ctx<'_>, id: BudgetId) -> Result<BudgetLedger> {
    let ledger: BudgetLedger = ctx.tx.get(LEDGER, &id.0)?.ok_or(Outcome::NotFound)?;
    if ledger.id() != id {
        return Err(crate::store::corrupt("monetary ledger id"));
    }
    if ledger.reservations().next().is_some() {
        return Ok(ledger);
    }
    let rows = ctx
        .tx
        .scan::<rtk_delivery::Reservation>(RESERVATION, &id.0)?
        .into_iter()
        .map(|(_, row)| row)
        .collect();
    Ok(ledger.restore_reservations(rows)?)
}
fn reservation_key(id: BudgetId, attempt: AttemptId) -> Vec<u8> {
    [id.0.as_slice(), attempt.as_bytes()].concat()
}
fn store(ctx: &Ctx<'_>, ledger: &mut BudgetLedger) -> Result<()> {
    let settled: Vec<_> = ledger
        .reservations()
        .filter(|r| r.state == rtk_delivery::ReservationState::Settled)
        .map(|r| r.id)
        .collect();
    for attempt in settled {
        let row = ledger.retire_settled(attempt)?;
        let key = reservation_key(ledger.id(), attempt);
        ctx.tx.put(RETIRED, &key, &row)?;
        ctx.tx.delete(RESERVATION, &key)?;
    }
    for row in ledger.reservations() {
        let key = reservation_key(ledger.id(), row.id);
        if ctx
            .tx
            .get::<rtk_delivery::Reservation>(RESERVATION, &key)?
            .as_ref()
            != Some(row)
        {
            ctx.tx.put(RESERVATION, &key, row)?;
        }
    }
    ctx.tx.put(LEDGER, &ledger.id().0, &ledger.storage_header())
}

fn tariff_key(id: BudgetId, model: &ProviderModel) -> Result<Vec<u8>> {
    if !matches!(model.adapter.as_str(), "openai" | "anthropic")
        || model.model.is_empty()
        || model.model.len() > 128
    {
        return Err(Outcome::BudgetUnboundable.into());
    }
    Ok(rtk_codec::to_vec(&(id, model))?)
}

fn binding_key(id: BudgetId, request: RequestId) -> Vec<u8> {
    [id.0.as_slice(), request.as_bytes()].concat()
}
// Both an imminent call and a reported ambiguous call invalidate a no-call proof (§4.6, §14.3).
fn mark_started(ctx: &Ctx<'_>, ledger: BudgetId, request: RequestId) -> Result<()> {
    let key = binding_key(ledger, request);
    if !ctx.tx.exists(STARTED, &key)? {
        ctx.next_generation()?;
        ctx.tx.put(STARTED, &key, &())?;
    }
    Ok(())
}
fn uncertain_history(ctx: &Ctx<'_>) -> Result<bool> {
    Ok(*ctx
        .inner
        .startup
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        != crate::StartupState::Normal
        || ctx
            .inner
            .regressed
            .load(std::sync::atomic::Ordering::Acquire)
        || crate::rejoin::rejoin_state(ctx.tx)?.detected_at.is_some())
}

/// The cancellation gate and begin_provider_usage are serialized in this endpoint store.
/// No execution on a different device can be inferred from the local index.
pub(crate) fn generation_stop(
    ctx: &Ctx<'_>,
    space: rtk_types::SpaceId,
    request: RequestId,
) -> Result<Option<rtk_delivery::GenerationStop>> {
    use rtk_delivery::GenerationStop;
    let bindings = ctx
        .tx
        .scan::<BudgetId>(BY_REQUEST, &crate::request::key(space, request))?;
    if bindings.is_empty() {
        return Ok(None);
    }
    if uncertain_history(ctx)? {
        return Ok(Some(GenerationStop::Unknown));
    }
    for (_, ledger) in bindings {
        let key = binding_key(ledger, request);
        // Reconciliation can supply accepted usage independently of the local start marker.
        if ctx.tx.exists(STARTED, &key)?
            || ctx
                .tx
                .get::<rtk_delivery::Reservation>(RETIRED, &key)?
                .is_some_and(|row| row.settled > 0)
        {
            return Ok(Some(GenerationStop::Unknown));
        }
    }
    Ok(Some(GenerationStop::Stopped))
}

// A request capability and a secret-use approval grant no authority to spend.
// Apply the same decision when reserving and again just before starting the call.
fn authorize_spend(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
    ledger: BudgetId,
) -> Result<()> {
    check_spend(ctx, held.space, Some(held), ledger)
}

fn check_spend(
    ctx: &Ctx<'_>,
    space: rtk_types::SpaceId,
    held: Option<&crate::request::RequestRecord>,
    ledger: BudgetId,
) -> Result<()> {
    let principal = ctx.principal()?;
    crate::facts::require_fresh_in(ctx, space)?;
    crate::identity_journal::require_high_risk(ctx)?;
    if ctx.delegate.is_some() || !crate::facts::is_active(ctx, principal, ctx.inner.device)? {
        return Err(Outcome::PolicyDenied.into());
    }
    let record = crate::space::load(ctx.tx, space)?;
    if crate::andon::on_own_work(ctx, space)?.engaged() {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::budget::spend(
        ctx,
        &record,
        principal,
        Some(ctx.inner.device),
        Some(held.map_or(record.main_thread, |h| h.header.statement.thread)),
        held.map(|h| h.request_id()),
        &data_encoding::HEXLOWER.encode(&ledger.0),
    )
}

fn reservation_content(
    ctx: &Ctx<'_>,
    id: BudgetId,
    space: rtk_types::SpaceId,
    request: RequestId,
) -> Result<[u8; 32]> {
    let held = crate::request::require(ctx.tx, space, request)?;
    crate::safety::boundary(ctx, space, request)?;
    crate::dispatch::retention_gate(ctx, held.message())?.map_err(SdkError::Outcome)?;
    let content = held.header.statement.content_commitment.0;
    authorize_spend(ctx, &held, id)?;
    Ok(content)
}

fn check_binding(
    previous: &ModelCostBinding,
    space: rtk_types::SpaceId,
    content: [u8; 32],
    input: CostInput,
    model: Option<&ProviderModel>,
) -> Result<()> {
    if previous.space != space
        || previous.content != content
        || previous.model.as_ref() != model
        || previous.input != input
    {
        return Err(Outcome::CasConflict.into());
    }
    Ok(())
}

fn reservation_prices(
    ctx: &Ctx<'_>,
    id: BudgetId,
    input: CostInput,
    model: Option<&ProviderModel>,
) -> Result<(Option<PriceTable>, Option<rtk_crypto::VerifyingKey>)> {
    let (prices, report_key) = if let Some(provider) = model {
        let key = tariff_key(id, provider)?;
        let (limits, prices, report_key) = ctx
            .tx
            .get::<Tariff>(PROVIDER, &key)?
            .ok_or(Outcome::BudgetUnboundable)?;
        if limits
            .max_input
            .is_some_and(|limit| input.max_input.is_none_or(|n| n > limit))
            || limits
                .max_output
                .is_some_and(|limit| input.max_output.is_none_or(|n| n > limit))
            || limits
                .tool_cost
                .is_some_and(|cost| input.tool_cost != Some(cost))
        {
            return Err(Outcome::BudgetUnboundable.into());
        }
        let priced =
            rtk_delivery::defensible_maximum(limits, prices, rtk_delivery::BudgetMode::Strict)
                .is_ok();
        (prices.filter(|_| priced), report_key)
    } else {
        (ctx.tx.get::<PriceTable>(PRICES, &id.0)?, None)
    };
    Ok((prices, report_key))
}

/// One ledger's current accounting for a request (§14.3, §21.1).
pub struct RequestCharge {
    pub ledger: BudgetId,
    pub control: rtk_delivery::CredentialControl,
    pub advisory: bool,
    pub reservation: rtk_delivery::Reservation,
}

struct Decision {
    prices: Option<PriceTable>,
    report_key: Option<rtk_crypto::VerifyingKey>,
    path: Vec<BudgetSlot>,
    reservation: Option<rtk_delivery::Reservation>,
}

/// Apply only to the supplied in-memory ledger. Preview and execution read the
/// same tariff, parent slots and maximum. The caller alone persists a debit.
fn decide_reservation(
    ctx: &Ctx<'_>,
    ledger: &mut BudgetLedger,
    space: rtk_types::SpaceId,
    request: RequestId,
    input: CostInput,
    model: Option<&ProviderModel>,
) -> Result<Decision> {
    let (prices, report_key) = reservation_prices(ctx, ledger.id(), input, model)?;
    let mode = if ledger.advisory() {
        rtk_delivery::BudgetMode::Advisory
    } else {
        rtk_delivery::BudgetMode::Strict
    };
    let maximum = rtk_delivery::defensible_maximum(input, prices, mode);
    if let Some(sink) = ctx.inner.trace.get() {
        sink.record(rtk_env::TraceRecord::new(
            "runtime.maximum",
            rtk_codec::to_vec(&(input, prices, mode)).unwrap_or_default(),
            rtk_delivery::trace::encode(&maximum).unwrap_or_default(),
            ctx.now,
        ));
    }
    let maximum = match maximum? {
        None if model.is_some() => Some(ledger.advisory_slot(input.max_output)?),
        other => other,
    };
    let path = slots(ctx, ledger.id())?;
    let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
    let reservation = maximum
        .map(|maximum| {
            let attempt = AttemptId::from_bytes(*request.as_bytes());

            let trace = ctx.inner.trace.get().map(|sink| {
                (
                    sink,
                    rtk_delivery::trace::Input::ReserveTree {
                        path: path.clone(),
                        ledger: ledger.clone(),
                        attempt,
                        effect,
                        maximum,
                    },
                )
            });
            let result =
                ledger.reserve(attempt, effect, maximum, BudgetSlot::admit(&path), ctx.now);
            if let Some((sink, input)) = trace {
                sink.record(rtk_env::TraceRecord::new(
                    input.machine(),
                    rtk_codec::to_vec(&input).unwrap_or_default(),
                    rtk_delivery::trace::encode(&result).unwrap_or_default(),
                    ctx.now,
                ));
            }
            result.map_err(SdkError::from)
        })
        .transpose()?;
    Ok(Decision {
        prices,
        report_key,
        path,
        reservation,
    })
}

fn view(ledger: &BudgetLedger) -> Result<BudgetView> {
    let (reserved, settled, disputed) = ledger.totals();
    let amount = |n: u128| u64::try_from(n).map_err(|_| SdkError::Outcome(Outcome::BudgetDenied));
    Ok(BudgetView {
        ledger: ledger.id(),
        reserved: amount(reserved)?,
        settled: amount(settled)?,
        disputed: amount(disputed)?,
        headroom: ledger.headroom(),
        advisory: ledger.advisory(),
        self_reported_unverified: ledger.self_reported_spend(),
        finite_overshoot_bound: if ledger.advisory() { None } else { Some(0) },
        bound_requires_correct_prices_and_provider_output_limit: !ledger.advisory(),
        reservations: ledger.reservations().cloned().collect(),
        generation_ended: None,
    })
}

impl Endpoint {
    /// §21.5. Preview the local ledger and all ancestor slots. A new provider call has
    /// no accepted request yet, so its authority and eventual binding remain conditional.
    pub async fn preview_reservation(
        &self,
        id: BudgetId,
        space: rtk_types::SpaceId,
        request: RequestId,
        input: rtk_delivery::CostInput,
        model: Option<ProviderModel>,
    ) -> Result<([u8; 32], std::result::Result<Option<u64>, Outcome>)> {
        self.inspect(move |ctx| {
            let mut ledger = load(ctx, id)?;
            let tariff = model
                .as_ref()
                .map(|m| ctx.tx.get::<Tariff>(PROVIDER, &tariff_key(id, m)?))
                .transpose()?
                .flatten();
            let prices = ctx.tx.get::<PriceTable>(PRICES, &id.0)?;
            let path = slots(ctx, id)?;
            let previous = ctx
                .tx
                .get::<ModelCostBinding>(BINDING, &binding_key(id, request))?;
            let snapshot = rtk_proto::tagged_digest(
                "ratatoskr.preflight.monetary/1",
                &(&ledger, prices, &path, &previous, &model, &tariff, input),
            )?;
            let mut decide = || -> Result<Option<rtk_delivery::Reservation>> {
                if model.is_none() || crate::request::load(ctx.tx, space, request)?.is_some() {
                    let content = reservation_content(ctx, id, space, request)?;
                    if let Some(previous) = &previous {
                        check_binding(previous, space, content, input, model.as_ref())?;
                        return Ok(previous.reservation.clone());
                    }
                } else {
                    if previous.is_some() {
                        return Err(Outcome::Unknown.into());
                    }
                    check_spend(ctx, space, None, id)?;
                }
                Ok(
                    decide_reservation(ctx, &mut ledger, space, request, input, model.as_ref())?
                        .reservation,
                )
            };
            Ok((
                snapshot,
                decide()
                    .map(|row| {
                        row.filter(|r| !r.maximum.unpriced())
                            .map(|r| r.maximum.amount())
                    })
                    .map_err(|e| e.outcome()),
            ))
        })
        .await
    }

    /// Persist one monetary ledger decision. The daemon restricts configuration/allocation to its administrative principal.
    pub async fn monetary_budget(&self, command: Command) -> Result<BudgetView> {
        self.apply_budget(command, None).await
    }

    /// Reserve a generation at this model's tariff in the same transaction as the debit.
    pub async fn reserve_provider(
        &self,
        ledger: BudgetId,
        space: rtk_types::SpaceId,
        request: RequestId,
        input: CostInput,
        model: ProviderModel,
    ) -> Result<BudgetView> {
        self.apply_budget(
            Command::Reserve {
                ledger,
                space,
                request,
                input,
            },
            Some(model),
        )
        .await
    }

    async fn apply_budget(
        &self,
        command: Command,
        model: Option<ProviderModel>,
    ) -> Result<BudgetView> {
        self.run_changed(move |ctx| {
            let id = match command {
                Command::Create {
                    ledger,
                    mode,
                    control,
                    ceiling,
                    concurrency,
                } => {
                    if concurrency == 0 || concurrency > 4096 {
                        return Err(Outcome::BudgetDenied.into());
                    }
                    if ctx.tx.exists(LEDGER, &ledger.0)? || ctx.tx.exists(EXPORTED, &ledger.0)? {
                        return Err(Outcome::CasConflict.into());
                    }
                    ctx.tx.put(
                        LEDGER,
                        &ledger.0,
                        &BudgetLedger::new(ledger, mode, control, ceiling, concurrency),
                    )?;
                    ctx.tx.put(IN_FLIGHT, &ledger.0, &0_u64)?;
                    ledger
                }
                Command::AllocateSpace { .. } | Command::SettleSpace { .. } => {
                    return Err(Outcome::TargetUnavailable.into());
                }
                Command::Delegate {
                    parent,
                    child,
                    amount,
                    concurrency,
                } => {
                    if concurrency == 0
                        || concurrency > 4096
                        || ctx.tx.exists(LEDGER, &child.0)?
                        || ctx.tx.exists(EXPORTED, &child.0)?
                    {
                        return Err(Outcome::BudgetDenied.into());
                    }
                    let mut ledger = load(ctx, parent)?;
                    let mut child_ledger = ledger.delegate_slice(child, amount, concurrency)?;
                    store(ctx, &mut ledger)?;
                    store(ctx, &mut child_ledger)?;
                    ctx.tx.put(IN_FLIGHT, &child.0, &0_u64)?;
                    child
                }
                Command::Rebalance {
                    parent,
                    child,
                    amount,
                } => {
                    if parent == child {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let mut ledger = load(ctx, parent)?;
                    let mut child_ledger = load(ctx, child)?;
                    ledger.rebalance(&mut child_ledger, amount)?;
                    store(ctx, &mut ledger)?;
                    store(ctx, &mut child_ledger)?;
                    child
                }
                Command::BindProvider {
                    ledger,
                    model,
                    limits,
                    report_key,
                    prices,
                } => {
                    let state = load(ctx, ledger)?;
                    if state.control() != rtk_delivery::CredentialControl::Controlled {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let key = tariff_key(ledger, &model)?;
                    let facts = rtk_labels::ConfigFacts {
                        strict_budget: !state.advisory(),
                        operation_cost_unboundable: rtk_delivery::defensible_maximum(
                            limits,
                            prices,
                            rtk_delivery::BudgetMode::Strict,
                        )
                        .is_err(),
                        ..Default::default()
                    };
                    rtk_labels::combinations::reject(&facts)
                        .map_err(|e| SdkError::Outcome(e.outcome))?;
                    if let Some((_, Some(old), _)) = ctx.tx.get::<Tariff>(PROVIDER, &key)?
                        && prices.is_none_or(|p| p.version <= old.version)
                    {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    ctx.tx.put(
                        PROVIDER,
                        &key,
                        &(limits, prices, report_key.map(|key| *key)),
                    )?;
                    ledger
                }
                Command::Prices { ledger, prices } => {
                    load(ctx, ledger)?;
                    if let Some(old) = ctx.tx.get::<PriceTable>(PRICES, &ledger.0)?
                        && prices.version <= old.version
                    {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    ctx.tx.put(PRICES, &ledger.0, &prices)?;
                    ledger
                }
                Command::Reserve {
                    ledger: id,
                    space,
                    request,
                    input,
                } => {
                    let mut ledger = load(ctx, id)?;
                    let content = reservation_content(ctx, id, space, request)?;
                    let key = binding_key(id, request);
                    if let Some(previous) = ctx.tx.get::<ModelCostBinding>(BINDING, &key)? {
                        check_binding(&previous, space, content, input, model.as_ref())?;
                        return view(&ledger);
                    }
                    let Decision {
                        prices,
                        report_key,
                        path,
                        reservation,
                    } = decide_reservation(
                        ctx,
                        &mut ledger,
                        space,
                        request,
                        input,
                        model.as_ref(),
                    )?;
                    if reservation.is_some() {
                        for slot in path {
                            ctx.tx.put(IN_FLIGHT, &slot.ledger.0, &(slot.used + 1))?;
                        }
                        let mut index = crate::request::key(space, request);
                        index.extend_from_slice(&id.0);
                        ctx.tx.put(BY_REQUEST, &index, &id)?;
                    }
                    ctx.tx.put(
                        BINDING,
                        &key,
                        &ModelCostBinding {
                            ledger: id,
                            space,
                            request,
                            content,
                            model,
                            report_key,
                            input,
                            prices,
                            reservation,
                        },
                    )?;
                    store(ctx, &mut ledger)?;
                    id
                }
                Command::ReconcileProvider {
                    ledger,
                    request,
                    report,
                } => {
                    let key = binding_key(ledger, request);
                    let binding: ModelCostBinding =
                        ctx.tx.get(BINDING, &key)?.ok_or(Outcome::NotFound)?;
                    let signer = binding.report_key.as_ref().ok_or(Outcome::PolicyDenied)?;
                    let usage = report
                        .verify(signer)
                        .map_err(|_| SdkError::Outcome(Outcome::PolicyDenied))?;
                    if usage.reference != binding.usage_reference()?
                        || !ctx.tx.exists(STARTED, &key)?
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    if let Some(old) = ctx
                        .tx
                        .get::<rtk_proto::Signed<rtk_delivery::ProviderUsage>>(REPORT, &key)?
                    {
                        if old != report {
                            return Err(Outcome::CasConflict.into());
                        }
                        return view(&load(ctx, ledger)?);
                    }
                    let attempt = AttemptId::from_bytes(*request.as_bytes());
                    if load(ctx, ledger)?
                        .reservation(attempt)
                        .is_none_or(|r| r.state != rtk_delivery::ReservationState::Disputed)
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let result =
                        settle_usage(ctx, &binding, usage.input_tokens, usage.output_tokens)?;
                    ctx.tx.put(REPORT, &key, &report)?;
                    return Ok(result);
                }
                Command::Ambiguous {
                    ledger: id,
                    request,
                } => {
                    let mut ledger = load(ctx, id)?;
                    let attempt = AttemptId::from_bytes(*request.as_bytes());
                    let state = ledger.reservation(attempt).map(|row| row.state);
                    if matches!(
                        state,
                        Some(
                            rtk_delivery::ReservationState::Reserved
                                | rtk_delivery::ReservationState::Disputed
                        )
                    ) {
                        mark_started(ctx, id, request)?;
                        if state == Some(rtk_delivery::ReservationState::Reserved) {
                            ledger.settle_ambiguous(attempt)?;
                        }
                    }
                    store(ctx, &mut ledger)?;
                    id
                }
                Command::Cancel {
                    ledger: id,
                    request,
                } => {
                    let mut ledger = load(ctx, id)?;
                    let attempt = AttemptId::from_bytes(*request.as_bytes());
                    let started = ctx.tx.exists(STARTED, &binding_key(id, request))?;
                    if !started && uncertain_history(ctx)? {
                        return Err(Outcome::OutcomeUnknown { reason: None }.into());
                    }
                    if started && ledger.reservation(attempt).is_some() {
                        ctx.tx.put(CANCELLED, &binding_key(id, request), &())?;
                    }
                    if let Some(row) = ledger.reservation(attempt) {
                        match row.state {
                            rtk_delivery::ReservationState::Reserved => {
                                ledger.cancel(attempt, !started)?;
                                if !started {
                                    release_slot(ctx, id)?;
                                }
                            }
                            rtk_delivery::ReservationState::Disputed if !started => {
                                ledger.reconcile(attempt, 0)?;
                                release_slot(ctx, id)?;
                            }
                            _ => {}
                        }
                    } else if !ctx.tx.exists(RETIRED, &reservation_key(id, attempt))? {
                        return Err(Outcome::NotFound.into());
                    }
                    store(ctx, &mut ledger)?;
                    id
                }
                Command::ConfirmGenerationEnded { ledger, request } => {
                    if ctx.delegate.is_some()
                        || ctx.identity()?.credential.statement.kind
                            != rtk_proto::PrincipalKind::Human
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let state = load(ctx, ledger)?;
                    let key = binding_key(ledger, request);
                    let mut result = view(&state)?;
                    if let Some(receipt) = ctx.tx.get(ENDED, &key)? {
                        result.generation_ended = Some(receipt);
                        return Ok(result);
                    }
                    let attempt = AttemptId::from_bytes(*request.as_bytes());
                    let row = state.reservation(attempt).ok_or(Outcome::NotFound)?;
                    if row.state != rtk_delivery::ReservationState::Disputed
                        || !ctx.tx.exists(STARTED, &key)?
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let binding: ModelCostBinding =
                        ctx.tx.get(BINDING, &key)?.ok_or(Outcome::NotFound)?;
                    let receipt = rtk_proto::Signed::sign(
                        rtk_delivery::GenerationEnded {
                            ledger,
                            request,
                            space: binding.space,
                            operator: ctx.principal()?,
                            device: ctx.inner.device,
                            at: ctx.now,
                            disputed_maximum: row.disputed,
                        },
                        ctx.inner.keys().signing(),
                    )?;
                    ctx.next_generation()?;
                    // Rebuild any missing counter before recording the release.
                    release_slot(ctx, ledger)?;
                    ctx.tx.put(ENDED, &key, &receipt)?;
                    result.generation_ended = Some(receipt);
                    return Ok(result);
                }
                Command::SelfReport {
                    ledger: id,
                    report,
                    amount,
                } => {
                    let mut ledger = match load(ctx, id) {
                        Ok(ledger) => ledger,
                        Err(error)
                            if error.outcome() == Outcome::NotFound
                                && !ctx.tx.exists(EXPORTED, &id.0)? =>
                        {
                            BudgetLedger::new(
                                id,
                                rtk_delivery::BudgetMode::Advisory,
                                rtk_delivery::CredentialControl::Uncontrolled,
                                0,
                                1,
                            )
                        }
                        Err(error) => return Err(error),
                    };
                    let key = [
                        id.0.as_slice(),
                        ctx.principal()?.as_bytes(),
                        report.as_bytes(),
                    ]
                    .concat();
                    if let Some(previous) = ctx.tx.get::<u64>("monetary-self-report", &key)? {
                        if previous != amount {
                            return Err(Outcome::CasConflict.into());
                        }
                        return view(&ledger);
                    }
                    ledger.self_report(amount)?;
                    ctx.tx.put("monetary-self-report", &key, &amount)?;
                    store(ctx, &mut ledger)?;
                    id
                }
            };
            view(&load(ctx, id)?)
        })
        .await
    }
    /// Read current durable amounts and their advisory qualification.
    pub async fn monetary_budget_view(&self, id: BudgetId) -> Result<BudgetView> {
        self.run(move |ctx| view(&load(ctx, id)?)).await
    }
    /// Credential control and amounts at one cut, including unverified reports.
    pub async fn monetary_diagnostic(
        &self,
        id: BudgetId,
    ) -> Result<(rtk_delivery::CredentialControl, BudgetView)> {
        self.inspect(move |ctx| {
            let ledger = load(ctx, id)?;
            Ok((ledger.control(), view(&ledger)?))
        })
        .await
    }

    /// Only charges actually bound to this request. A self-report ID is not a request link.
    pub async fn request_charges(
        &self,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<Vec<crate::RequestCharge>> {
        self.inspect(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let attempt = AttemptId::from_bytes(*request.as_bytes());
            ctx.tx
                .scan::<BudgetId>(BY_REQUEST, &crate::request::key(space, request))?
                .into_iter()
                .map(|(_, id)| {
                    let ledger = load(ctx, id)?;
                    let reservation = match ledger.reservation(attempt) {
                        Some(row) => row.clone(),
                        None => ctx.tx.require(
                            RETIRED,
                            &reservation_key(id, attempt),
                            "settled charge",
                        )?,
                    };
                    Ok(crate::RequestCharge {
                        ledger: id,
                        control: ledger.control(),
                        advisory: ledger.advisory(),
                        reservation,
                    })
                })
                .collect()
        })
        .await
    }

    /// Immutable binding of reservation, request content, prices in force and provider output limit.
    pub async fn model_cost_binding(
        &self,
        ledger: BudgetId,
        request: RequestId,
    ) -> Result<ModelCostBinding> {
        self.run(move |ctx| {
            ctx.tx
                .get(BINDING, &binding_key(ledger, request))?
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// A proxy calls this only on usage received directly from the authenticated provider channel. There is deliberately no caller-supplied usage-settlement local API.
    pub async fn settle_provider_usage(
        &self,
        ledger: BudgetId,
        request: RequestId,
        input_tokens: u64,
        output_tokens: u64,
    ) -> Result<BudgetView> {
        self.run_changed(move |ctx| {
            let binding: ModelCostBinding = ctx
                .tx
                .get(BINDING, &binding_key(ledger, request))?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            settle_usage(ctx, &binding, input_tokens, output_tokens)
        })
        .await
    }
    /// Wait for a sequenced request cancellation (including an ancestor's) or the
    /// operator cancelling this particular reservation. Subscribe before the first
    /// read so a cancellation racing the start marker cannot be missed.
    pub async fn wait_provider_cancel(
        &self,
        ledger: BudgetId,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<()> {
        let mut changes = self.changes();
        loop {
            if self
                .run(move |ctx| {
                    Ok(ctx.tx.exists(CANCELLED, &binding_key(ledger, request))?
                        || crate::safety::cancelled(ctx.tx, space, request)?)
                })
                .await?
            {
                return Ok(());
            }
            changes
                .changed()
                .await
                .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?;
        }
    }

    /// Persist immediately before the existing effect runner may call the provider (§14.3).
    /// Recovery charges at the maximum; verified unstarted work can be cancelled explicitly.
    pub async fn begin_provider_usage(&self, ledger: BudgetId, request: RequestId) -> Result<()> {
        self.run_changed(move |ctx| {
            let ledger_state = load(ctx, ledger)?;
            let attempt = AttemptId::from_bytes(*request.as_bytes());
            if ledger_state
                .reservation(attempt)
                .is_none_or(|r| r.state != rtk_delivery::ReservationState::Reserved)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let key = binding_key(ledger, request);
            let binding: ModelCostBinding = ctx.tx.get(BINDING, &key)?.ok_or(Outcome::NotFound)?;
            let held = crate::request::require(ctx.tx, binding.space, request)?;
            authorize_spend(ctx, &held, ledger)?;
            crate::safety::boundary(ctx, binding.space, request)?;
            if ctx.tx.exists(STARTED, &key)? {
                return Err(Outcome::PolicyDenied.into());
            }
            mark_started(ctx, ledger, request)
        })
        .await
    }
    /// After a proxy crash, reservations remain charged at the maximum until direct usage reports reconcile them (§14.3).
    pub async fn recover_monetary_budgets(&self) -> Result<()> {
        self.run_changed(move |ctx| {
            ctx.recover_records(LEDGER, |ctx, key| {
                let id = BudgetId(crate::store::exact(key, "monetary ledger key")?);
                let mut ledger = load(ctx, id)?;
                let reserved: Vec<_> = ledger
                    .reservations()
                    .filter(|r| r.state == rtk_delivery::ReservationState::Reserved)
                    .map(|r| r.id)
                    .collect();
                for id in reserved {
                    ledger.settle_ambiguous(id)?;
                }
                store(ctx, &mut ledger)
            })
        })
        .await
    }
}

fn settle_usage(
    ctx: &Ctx<'_>,
    binding: &ModelCostBinding,
    input_tokens: u64,
    output_tokens: u64,
) -> Result<BudgetView> {
    let ledger = binding.ledger;
    let request = binding.request;
    if binding.input.max_input.is_none_or(|max| input_tokens > max)
        || binding
            .input
            .max_output
            .is_none_or(|max| output_tokens > max)
    {
        return Err(Outcome::BudgetDenied.into());
    }
    // Price finite authenticated usage with the same cost model used for reservation.
    let actual = if binding
        .reservation
        .as_ref()
        .is_some_and(|r| r.maximum.unpriced())
    {
        // Retain the provider's counts. Only a concurrency slot was reserved.
        let key = binding_key(ledger, request);
        let counts = (input_tokens, output_tokens);
        if ctx
            .tx
            .get::<(u64, u64)>("monetary-unpriced-usage", &key)?
            .is_some_and(|old| old != counts)
        {
            return Err(Outcome::CasConflict.into());
        }
        ctx.tx.put("monetary-unpriced-usage", &key, &counts)?;
        0
    } else {
        rtk_delivery::defensible_maximum(
            rtk_delivery::CostInput {
                max_input: Some(input_tokens),
                max_output: Some(output_tokens),
                provider_output_cap: true,
                tool_cost: binding.input.tool_cost,
            },
            binding.prices,
            rtk_delivery::BudgetMode::Strict,
        )?
        .ok_or(SdkError::Outcome(Outcome::BudgetUnboundable))?
        .amount()
    };
    let mut ledger_state = load(ctx, ledger)?;
    let attempt = AttemptId::from_bytes(*request.as_bytes());
    if let Some(previous) = ctx
        .tx
        .get::<rtk_delivery::Reservation>(RETIRED, &reservation_key(ledger, attempt))?
    {
        return if previous.settled == actual {
            view(&ledger_state)
        } else {
            Err(Outcome::CasConflict.into())
        };
    }
    let reservation = ledger_state
        .reservation(attempt)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    match reservation.state {
        rtk_delivery::ReservationState::Reserved => {
            ledger_state.settle(attempt, actual)?;
        }
        rtk_delivery::ReservationState::Disputed => {
            ledger_state.reconcile(attempt, actual)?;
        }
        rtk_delivery::ReservationState::Settled if reservation.settled == actual => {
            return view(&ledger_state);
        }
        _ => return Err(Outcome::CasConflict.into()),
    }
    if !ctx.tx.exists(ENDED, &binding_key(ledger, request))? {
        release_slot(ctx, ledger)?;
    }
    store(ctx, &mut ledger_state)?;
    view(&ledger_state)
}

impl Endpoint {
    /// Read a published space slice from the sequencer's signed policy.
    pub async fn space_budget(
        &self,
        space: rtk_types::SpaceId,
        child: BudgetId,
    ) -> Result<Option<rtk_broker::budget::BudgetSlice>> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let policy = ctx
                .tx
                .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, space.as_bytes())?;
            Ok(policy.and_then(|p| {
                p.budgets
                    .get(&data_encoding::HEXLOWER.encode(&child.0))
                    .cloned()
            }))
        })
        .await
    }

    /// Close a fixed-cost space reservation after the sequenced result. The payer
    /// cannot assert a smaller charge or substitute a provider's token usage here.
    pub async fn settle_space_request(
        &self,
        client: &crate::BrokerClient,
        space: rtk_types::SpaceId,
        request: RequestId,
        child: BudgetId,
    ) -> Result<BudgetView> {
        let (settle, ceiling) = self
            .inspect(move |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                if held.requester != ctx.principal()? || held.history_only || held.result.is_none()
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                authorize_spend(ctx, &held, child)?;
                let header = &held.header.statement;
                let claim = header.budget_claim.as_ref().ok_or(Outcome::BudgetDenied)?;
                if claim.ledger != data_encoding::HEXLOWER.encode(&child.0) {
                    return Err(Outcome::BudgetDenied.into());
                }
                let policy = ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, space.as_bytes())?
                    .ok_or(Outcome::PolicyInputStale)?;
                let slice = policy
                    .budgets
                    .get(&claim.ledger)
                    .ok_or(Outcome::BudgetDenied)?;
                Ok((
                    rtk_broker::wire::BudgetSettle {
                        approvals: None,
                        space,
                        ledger: claim.ledger.clone(),
                        request,
                        settlement: rtk_broker::budget::Settlement::Usage {
                            actual: claim.amount,
                        },
                        idempotency_key: rtk_proto::IdempotencyKey(*request.as_bytes()),
                    },
                    slice.ceiling,
                ))
            })
            .await?;
        let result: rtk_broker::wire::BudgetSettled = client
            .request(&settle, std::time::Duration::from_secs(10))
            .await?;
        Ok(BudgetView {
            ledger: child,
            reserved: result.reserved,
            settled: result.settled,
            disputed: result.disputed,
            headroom: ceiling
                .saturating_sub(result.reserved)
                .saturating_sub(result.settled),
            advisory: false,
            self_reported_unverified: 0,
            finite_overshoot_bound: Some(0),
            bound_requires_correct_prices_and_provider_output_limit: true,
            reservations: Vec::new(),
            generation_ended: None,
        })
    }

    /// Delegate money and slots once to a space sequencer (§14.3). That sequencer owns
    /// all reservations against this slice. A lost acknowledgment never returns money:
    /// retry against the latest policy. A later generation fences an older reply.
    pub async fn allocate_space_budget(
        &self,
        client: &crate::BrokerClient,
        parent: BudgetId,
        child: BudgetId,
        space: rtk_types::SpaceId,
        amount: u64,
        concurrency: u32,
    ) -> Result<BudgetView> {
        let change = self
            .run_changed(move |ctx| {
                crate::facts::require_fresh_in(ctx, space)?;
                crate::identity_journal::require_high_risk(ctx)?;
                let record = crate::space::load(ctx.tx, space)?;
                if ctx.delegate.is_some()
                    || !record
                        .policy
                        .holds_at(ctx.principal()?, "space:admin", ctx.now)
                    || !record.is_operational()
                    || uncertain_history(ctx)?
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let mut policy = ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, space.as_bytes())?
                    .ok_or(Outcome::PolicyInputStale)?;
                let generation = policy.generation.next().ok_or(Outcome::PolicyDenied)?;
                let name = data_encoding::HEXLOWER.encode(&child.0);
                let mut ledger = load(ctx, parent)?;
                if ledger.advisory()
                    || concurrency == 0
                    || concurrency > 4096
                    || ctx.tx.exists(LEDGER, &child.0)?
                {
                    return Err(Outcome::BudgetDenied.into());
                }
                let mut allocation =
                    if let Some(held) = ctx.tx.get::<Allocation>(EXPORTED, &child.0)? {
                        if held.space != space
                            || held.slice.parent() != Some(parent)
                            || held.slice.concurrency_cap() != concurrency
                            || held.generation > generation
                        {
                            return Err(Outcome::CasConflict.into());
                        }
                        held
                    } else {
                        if policy.budgets.contains_key(&name) {
                            return Err(Outcome::CasConflict.into());
                        }
                        for slot in slots(ctx, parent)? {
                            let used = slot
                                .used
                                .checked_add(u64::from(concurrency))
                                .ok_or(Outcome::BudgetDenied)?;
                            if used > u64::from(slot.cap) {
                                return Err(Outcome::BudgetDenied.into());
                            }
                            ctx.tx.put(IN_FLIGHT, &slot.ledger.0, &used)?;
                        }
                        Allocation {
                            space,
                            slice: ledger.delegate_slice(child, amount, concurrency)?,
                            generation,
                        }
                    };
                // An exported child has no local debits. Its headroom equals its full allocation.
                if amount > allocation.slice.headroom() {
                    ledger.rebalance(&mut allocation.slice, amount)?;
                }
                policy.budgets.insert(
                    name,
                    rtk_broker::budget::BudgetSlice {
                        ceiling: amount,
                        concurrency,
                    },
                );
                policy = crate::local_broker::project_rights(ctx, &record, &policy)?;
                policy.generation = generation;
                policy
                    .validate(space)
                    .map_err(|e| SdkError::Outcome(e.outcome()))?;
                allocation.generation = generation;
                ctx.tx.put(EXPORTED, &child.0, &allocation)?;
                store(ctx, &mut ledger)?;
                Ok(rtk_broker::wire::PolicyChange { space, policy })
            })
            .await?;
        let _: rtk_broker::wire::AuthorityAck = client
            .request(&change, std::time::Duration::from_secs(10))
            .await?;
        self.run_changed(move |ctx| {
            let mut allocation = ctx
                .tx
                .get::<Allocation>(EXPORTED, &child.0)?
                .ok_or(Outcome::NotFound)?;
            let mut ledger = load(ctx, parent)?;
            if allocation.generation == change.policy.generation {
                ledger.rebalance(&mut allocation.slice, amount)?;
                // No other proposal at this generation can now commit.
                allocation.generation =
                    allocation.generation.next().ok_or(Outcome::PolicyDenied)?;
                store(ctx, &mut ledger)?;
                ctx.tx.put(EXPORTED, &child.0, &allocation)?;
            }
            view(&ledger)
        })
        .await
    }
}
