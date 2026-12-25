//! Agent adapters on the user's own machine (PRD §17.1, §17.2): the command a harness's
//! lifecycle hook runs, and the installer of those hooks in the harness's own settings.
use crate::{SurfaceClient, reported};
use rtk_adapters::hooks::{self, Harness, HookInput, LifecycleEvent};
use rtk_api::{Operation, OperationId, dto, ops};
use rtk_types::{HasOutcome, Outcome};
use serde_json::Value;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

/// The harness waits 30 seconds, so the answer has to be there before.
const DEADLINE: Duration = Duration::from_secs(20);
/// Hook input carries the user's prompt, which can be long.
const MAX_INPUT: u64 = 16 * 1024 * 1024;

/// Answer one lifecycle hook. The exit status is 0 or 1 and never 2: a harness takes 2 as an
/// order to block the user's prompt.
pub(crate) async fn hook(client: Result<SurfaceClient, (Outcome, String)>) -> i32 {
    let answered = match client {
        Ok(client) => answer(&client)
            .await
            .map_err(|(outcome, reason)| (outcome, reason.to_owned())),
        Err(refused) => Err(refused),
    };
    match answered {
        Ok(()) => 0,
        Err((outcome, reason)) => {
            eprintln!("rtk inbox hook: {outcome}: {reason}");
            1
        }
    }
}

async fn answer(client: &SurfaceClient) -> Result<(), (Outcome, &'static str)> {
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_INPUT)
        .read_to_end(&mut input)
        .map_err(|_| (Outcome::Malformed, "hook input"))?;
    let input: HookInput =
        serde_json::from_slice(&input).map_err(|_| (Outcome::Malformed, "hook input"))?;
    let result: dto::InboxHookResult = call::<ops::InboxHook>(
        client,
        &dto::InboxHookRequest {
            event: match input.hook_event_name {
                LifecycleEvent::SessionStart => dto::HookEvent::SessionStart,
                LifecycleEvent::UserPromptSubmit => dto::HookEvent::UserPromptSubmit,
                LifecycleEvent::Stop => dto::HookEvent::Stop,
            },
            stop_hook_active: input.stop_hook_active,
        },
    )
    .await?;
    let Some(briefing) = result.briefing else {
        return Ok(());
    };
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "{}",
        hooks::answer(input.hook_event_name, &briefing)
    )
    .and_then(|()| stdout.flush())
    .map_err(|_| (Outcome::Failed, "hook output"))?;
    drop(stdout);
    // The harness has the briefing. A wake that is not reported is given again later.
    call::<ops::InboxPresented>(
        client,
        &dto::InboxPresentedRequest {
            messages: result.shown,
            named: result.named,
        },
    )
    .await
    .map(|_: dto::Empty| ())
}

async fn call<O: Operation>(
    client: &SurfaceClient,
    request: &O::Request,
) -> Result<O::Result, (Outcome, &'static str)> {
    let arguments = serde_json::to_vec(request).map_err(|_| (Outcome::Malformed, "request"))?;
    let body = client
        .call(O::spec(), &arguments, DEADLINE)
        .await
        .map_err(|error| (error.outcome(), "local API"))?;
    let response: dto::Response<O::Result> =
        serde_json::from_slice(&body).map_err(|_| (Outcome::Malformed, "local API answer"))?;
    match response.reply {
        dto::Reply::Completed { result } => Ok(result),
        dto::Reply::Reported { outcome, .. } => Err((outcome, "local API")),
    }
}

/// `rtk adapter hooks`: edit or read a harness's settings here, as the user who owns them.
pub(crate) fn hooks(request: &dto::AdapterHooksRequest) -> Value {
    let operation = OperationId::AdapterHooks;
    let result = apply(request).and_then(|result| {
        ops::AdapterHooks::response(dto::Reply::Completed { result })
            .ok()
            .and_then(|response| serde_json::to_value(response).ok())
            .ok_or((Outcome::Failed, "response".to_owned()))
    });
    result.unwrap_or_else(|(outcome, reason)| reported(operation, outcome, Some(&reason)))
}

fn apply(request: &dto::AdapterHooksRequest) -> Result<dto::AdapterHooksResult, (Outcome, String)> {
    let harness = match request.harness {
        dto::HarnessName::ClaudeCode => Harness::ClaudeCode,
        dto::HarnessName::Codex => Harness::Codex,
    };
    let directory = request
        .directory
        .as_ref()
        .map(PathBuf::from)
        .or_else(|| harness.directory(|name| std::env::var_os(name).map(PathBuf::from)))
        .ok_or((
            Outcome::NotFound,
            "no settings directory; give one with --directory".to_owned(),
        ))?;
    let refused = |error: rtk_adapters::AdapterError| (error.outcome(), error.to_string());
    let changed = match request.action {
        dto::HooksAction::Install => {
            hooks::install(harness, &directory)
                .map_err(refused)?
                .changed
        }
        dto::HooksAction::Remove => hooks::remove(harness, &directory).map_err(refused)?.changed,
        dto::HooksAction::Inspect => false,
    };
    let report = hooks::inspect(harness, &directory).map_err(refused)?;
    let events = |events: Vec<LifecycleEvent>| {
        events
            .into_iter()
            .map(|event| match event {
                LifecycleEvent::SessionStart => dto::HookEvent::SessionStart,
                LifecycleEvent::UserPromptSubmit => dto::HookEvent::UserPromptSubmit,
                LifecycleEvent::Stop => dto::HookEvent::Stop,
            })
            .collect()
    };
    let next_step = (!report.installed.is_empty()).then_some(match harness {
        Harness::ClaudeCode => {
            "Start Claude Code with RTK_AGENT set to the agent's name, or RTK_API_TOKEN to its \
             credential. In any other session the hooks do nothing."
        }
        Harness::Codex => {
            "Codex runs new and changed hooks only after you review them with /hooks. Start it \
             with RTK_AGENT set to the agent's name, or RTK_API_TOKEN to its credential. In any \
             other session the hooks do nothing."
        }
    });
    Ok(dto::AdapterHooksResult {
        path: report.path.display().to_string(),
        changed,
        installed: events(report.installed),
        conflicting: events(report.conflicting),
        disabled_by: report.disabled_by.map(str::to_owned),
        next_step: next_step.map(str::to_owned),
    })
}
