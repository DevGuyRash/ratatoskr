//! Agent adapters on the local API (PRD §11.6, §11.7, §17.1): what each adapter does, and the
//! briefing a harness's lifecycle hook takes for the agent it runs (tier B).
use super::*;
use rtk_adapters::briefing::{HOOK_LIMIT, Occasion};
use rtk_api::dto;
use rtk_types::WakeTier;

/// The wakes one hook takes at most: what its briefing has room to name.
const MAX_HOOK_WAKES: usize = 8;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match request {
        Request::AdapterStatus(_) => status(operation, &context).await,
        // A daemon serves callers that are not the user at the keyboard, and it may run as
        // another account: it never edits a harness's settings.
        Request::AdapterHooks(_) => crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("run `rtk adapter hooks` as the user whose settings they are"),
        ),
        Request::InboxHook(input) => hook(operation, input, &context).await,
        Request::InboxPresented(input) => {
            if input.messages.len() > 256 || input.named.len() > 256 {
                return Err(Error::malformed("presented messages"));
            }
            context
                .endpoint()?
                .endpoint()
                .presented(input.messages, input.named, WakeTier::B)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, dto::Empty {})
        }
        _ => Err(Error::malformed("adapter operation mismatch")),
    }
}

async fn status(operation: OperationId, context: &DispatchContext) -> Result<Value> {
    let mut principals = vec![context.endpoint()?.principal()];
    let owner = match context.caller {
        Some(caller) => context.agents.is_owner(caller.token).await,
        None => true,
    };
    if owner {
        principals.extend(
            context
                .agents
                .endpoints()
                .await
                .iter()
                .map(|endpoint| endpoint.principal()),
        );
    }
    crate::api::completed(
        operation,
        dto::AdapterStatusResult {
            agents: principals
                .into_iter()
                .map(|principal| context.lifecycle.adapters.view(principal))
                .collect(),
        },
    )
}

/// The briefing for one lifecycle event. At `Stop` a briefing makes the agent go on, and only a
/// wake may start model work (§11.9), so there it answers wakes alone and never twice in a row.
async fn hook(
    operation: OperationId,
    input: dto::InboxHookRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    let nothing = || {
        crate::api::completed(
            operation,
            dto::InboxHookResult {
                briefing: None,
                shown: Vec::new(),
                named: Vec::new(),
            },
        )
    };
    let stopping = input.event == dto::HookEvent::Stop;
    if stopping && input.stop_hook_active {
        return nothing();
    }
    let wakes = endpoint.take_wakes(MAX_HOOK_WAKES).await.map_err(domain)?;
    if wakes.is_empty() {
        let unread = endpoint.unread(1).await.map_err(domain)?;
        // A session that starts hears of everything unread; a prompt only of what is new.
        let any = !unread.messages.is_empty() || unread.presented > 0;
        let earlier = input.event == dto::HookEvent::SessionStart && any;
        let notices_only = input.event == dto::HookEvent::SessionStart
            && !any
            && !endpoint
                .briefing_notices()
                .await
                .map_err(domain)?
                .is_empty();
        if stopping || !(unread.fresh || earlier || notices_only) {
            return nothing();
        }
    }
    let (briefing, mut references) = crate::agent::briefing::assemble(
        context,
        &runtime,
        &context.state_dir,
        Occasion::TurnBoundary,
        &wakes,
        HOOK_LIMIT,
    )
    .await?;
    references.extend_from_slice(&briefing.named);
    if let Err(error) = endpoint
        .authorize_briefing(None, briefing.shown.clone(), references)
        .await
    {
        if rtk_types::HasOutcome::outcome(&error) == Outcome::DeclinedByExecutor {
            return nothing();
        }
        return Err(domain(error));
    }
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    crate::api::completed(
        operation,
        dto::InboxHookResult {
            briefing: Some(briefing.text),
            shown: briefing.shown,
            named: briefing.named,
        },
    )
}
