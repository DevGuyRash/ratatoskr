//! Endpoint-owned monetary slices, reservations and uncertainty retention (PRD §14.3).
//! These are local ledger allocations, intended for the credential proxy. Preparing a binding reserves a maximum; it never asserts a provider call happened. Only the proxy's authenticated provider channel may settle actual usage.
use crate::endpoint::{Ctx, Endpoint};
use crate::{Result, SdkError};
use rtk_delivery::{
    BudgetCommand as Command, BudgetId, BudgetLedger, BudgetView, ModelCostBinding, PriceTable,
};
use rtk_types::{AttemptId, Outcome, RequestId};
const LEDGER: &str = "monetary-ledger";
const PRICES: &str = "monetary-prices";
const BINDING: &str = "monetary-binding";
fn load(ctx: &Ctx<'_>, id: BudgetId) -> Result<BudgetLedger> {
    ctx.tx
        .get(LEDGER, &id.0)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}
fn binding_key(id: BudgetId, request: RequestId) -> Vec<u8> {
    [id.0.as_slice(), request.as_bytes()].concat()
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
        reservations: ledger.reservations().cloned().collect(),
    })
}
impl Endpoint {
    /// Persist one monetary ledger decision. The daemon restricts configuration/allocation to its administrative principal.
    pub async fn monetary_budget(&self, command: Command) -> Result<BudgetView> {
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
                    if ctx.tx.exists(LEDGER, &ledger.0)? {
                        return Err(Outcome::CasConflict.into());
                    }
                    ctx.tx.put(
                        LEDGER,
                        &ledger.0,
                        &BudgetLedger::new(ledger, mode, control, ceiling, concurrency),
                    )?;
                    ledger
                }
                Command::Delegate {
                    parent,
                    child,
                    amount,
                    concurrency,
                } => {
                    if concurrency == 0 || concurrency > 4096 || ctx.tx.exists(LEDGER, &child.0)? {
                        return Err(Outcome::BudgetDenied.into());
                    }
                    let mut ledger = load(ctx, parent)?;
                    let child_ledger = ledger.delegate_slice(child, amount, concurrency)?;
                    ctx.tx.put(LEDGER, &parent.0, &ledger)?;
                    ctx.tx.put(LEDGER, &child.0, &child_ledger)?;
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
                    ctx.tx.put(LEDGER, &parent.0, &ledger)?;
                    ctx.tx.put(LEDGER, &child.0, &child_ledger)?;
                    child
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
                    let held = crate::request::require(ctx.tx, space, request)?;
                    crate::safety::boundary(ctx, space, request)?;
                    crate::dispatch::retention_gate(ctx, held.message())?
                        .map_err(SdkError::Outcome)?;
                    let content = held.header.statement.content_commitment.0;
                    let record = crate::space::load(ctx.tx, space)?;
                    if held.requester != ctx.principal()?
                        && !record.policy.holds(ctx.principal()?, "spend")
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let prices = ctx.tx.get::<PriceTable>(PRICES, &id.0)?;
                    let key = binding_key(id, request);
                    if let Some(previous) = ctx.tx.get::<ModelCostBinding>(BINDING, &key)? {
                        if previous.space != space
                            || previous.content != content
                            || previous.input != input
                        {
                            return Err(Outcome::CasConflict.into());
                        }
                        return view(&ledger);
                    }
                    let maximum = rtk_delivery::defensible_maximum(
                        input,
                        prices,
                        if ledger.advisory() {
                            rtk_delivery::BudgetMode::Advisory
                        } else {
                            rtk_delivery::BudgetMode::Strict
                        },
                    )?;
                    let effect = crate::outbound::effect_id(ctx.tx, space, request)?;
                    let reservation = maximum
                        .map(|maximum| {
                            ledger.reserve(
                                AttemptId::from_bytes(*request.as_bytes()),
                                effect,
                                maximum,
                                Ok(()),
                                ctx.now,
                            )
                        })
                        .transpose()?;
                    ctx.tx.put(
                        BINDING,
                        &key,
                        &ModelCostBinding {
                            ledger: id,
                            space,
                            request,
                            content,
                            input,
                            prices,
                            reservation,
                        },
                    )?;
                    ctx.tx.put(LEDGER, &id.0, &ledger)?;
                    id
                }
                Command::Ambiguous {
                    ledger: id,
                    request,
                } => {
                    let mut ledger = load(ctx, id)?;
                    let attempt = AttemptId::from_bytes(*request.as_bytes());
                    if ledger
                        .reservation(attempt)
                        .is_some_and(|r| r.state == rtk_delivery::ReservationState::Reserved)
                    {
                        ledger.settle_ambiguous(attempt)?;
                    }
                    ctx.tx.put(LEDGER, &id.0, &ledger)?;
                    id
                }
                Command::SelfReport { ledger: id, amount } => {
                    let mut ledger = load(ctx, id)?;
                    ledger.self_report(amount)?;
                    ctx.tx.put(LEDGER, &id.0, &ledger)?;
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
            let prices = binding
                .prices
                .ok_or(SdkError::Outcome(Outcome::BudgetUnboundable))?;
            if binding.input.max_input.is_none_or(|max| input_tokens > max)
                || binding
                    .input
                    .max_output
                    .is_none_or(|max| output_tokens > max)
            {
                return Err(Outcome::BudgetDenied.into());
            }
            // Price finite authenticated usage with the same cost model used for reservation.
            let actual = rtk_delivery::defensible_maximum(
                rtk_delivery::CostInput {
                    max_input: Some(input_tokens),
                    max_output: Some(output_tokens),
                    provider_output_cap: true,
                    tool_cost: binding.input.tool_cost,
                },
                Some(prices),
                rtk_delivery::BudgetMode::Strict,
            )?
            .ok_or(SdkError::Outcome(Outcome::BudgetUnboundable))?
            .amount();
            let mut ledger_state = load(ctx, ledger)?;
            let attempt = AttemptId::from_bytes(*request.as_bytes());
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
            ctx.tx.put(LEDGER, &ledger.0, &ledger_state)?;
            view(&ledger_state)
        })
        .await
    }
    /// After a proxy crash, reservations remain charged at the maximum until direct usage reports reconcile them (§14.3).
    pub async fn recover_monetary_budgets(&self) -> Result<()> {
        self.run_changed(move |ctx| {
            for (key, mut ledger) in ctx.tx.scan::<BudgetLedger>(LEDGER, &[])? {
                let reserved: Vec<_> = ledger
                    .reservations()
                    .filter(|r| r.state == rtk_delivery::ReservationState::Reserved)
                    .map(|r| r.id)
                    .collect();
                for id in reserved {
                    ledger.settle_ambiguous(id)?;
                }
                ctx.tx.put(LEDGER, &key, &ledger)?;
            }
            Ok(())
        })
        .await
    }
}
