use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let (OperationId::Up, Request::Up(input)) = (operation, request) else {
        return Err(Error::malformed("up operation mismatch"));
    };
    let endpoint = context.endpoint()?;
    if let Some(display_name) = input.display_name {
        endpoint.set_display_name(display_name)?;
    }
    let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
    // Another agent uses the broker its installation has: it starts that one if need be, and
    // never chooses a different one for everybody.
    let owner = context.agents.installation_of(&endpoint).await;
    if owner.is_some() && input.broker.is_some() {
        return Err(Error::denied("the installation chooses its broker"));
    }
    let host = owner.as_ref().unwrap_or(&endpoint);
    let select = input.broker.is_some() && !host.is_installed();
    let broker = match input.broker {
        Some(broker) => Some(broker),
        None if owner.is_some() => host.installed_remote(&config).await?,
        None => host.remote_broker(&config)?,
    };
    let embedded_broker = if let Some(broker) = broker {
        if let Err(error) = host.start_remote_broker(&broker).await {
            let reason = error.reason().unwrap_or("remote broker attachment");
            let with_clock;
            let reason = if matches!(
                error.outcome(),
                Outcome::TargetUnavailable | Outcome::PolicyInputStale
            ) && host.endpoint().clock_difference().is_some()
                && reason != rtk_sdk::CLOCKS_APART
            {
                with_clock = format!("{reason}. {}", super::CLOCK_HINT);
                &with_clock
            } else {
                reason
            };
            return crate::api::reported(operation, error.outcome(), None, Some(reason));
        }
        if select && config.broker_endpoint() != Some(broker.as_str()) {
            context.config.select_broker(broker).await?;
        }
        false
    } else {
        if let Err(error) = host.start_embedded_broker().await {
            return crate::api::reported(
                operation,
                error.outcome(),
                None,
                error.reason().or(Some("embedded broker attachment")),
            );
        }
        true
    };
    match &owner {
        Some(owner) => endpoint.attach_with(owner).await?,
        None => context.agents.attach().await,
    }
    // Publish what the installed custodian earns and obtain this device's declaration now rather
    // than at the next maintenance round: S2 waits for the one (§25 F2) and a multi-party space
    // for the other (§12.1).
    if let Err(error) = crate::identity::maintain(&endpoint).await {
        tracing::info!(target: "rtk_service", %error, "publication waits for the next maintenance round");
    }
    // A bridge's own space is a general one, which its controllers' place can refuse (§25 F1).
    let (_space, info) = match endpoint.own_space().await {
        Ok(own) => own,
        Err(error) if error.outcome() == Outcome::NotAdmitted => {
            let held = endpoint.endpoint().airlock().await.map_err(domain)?;
            if let Some(item) = held
                .iter()
                .find(|item| item.solo && item.inviter == endpoint.principal())
            {
                return crate::api::reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(item.proposal),
                    Some(
                        "Your note-to-self is waiting. Review this invitation on your separate device with `rtkd device confirm`, return its answer here with `rtk confirm`, then repeat `rtk up`.",
                    ),
                );
            }
            context.lifecycle.introductions.notify_one();
            return crate::api::reported(operation, error.outcome(), None, error.reason());
        }
        Err(error) => return super::space::guided(operation, Err(error), &endpoint).await,
    };
    let proposal = match crate::recovery::prepare_handoff(&endpoint).await {
        Ok(proposal) => proposal,
        Err(error) => {
            return crate::api::reported(operation, error.outcome(), None, error.reason());
        }
    };
    let recovery_note = match proposal {
        None => Some(crate::recovery::no_handoff(endpoint.endpoint()).await?),
        Some(_) => None,
    };
    crate::identity::register_recovery(&endpoint).await;
    crate::api::completed(
        operation,
        rtk_api::dto::UpResult {
            principal: endpoint.principal(),
            device: endpoint.device(),
            solo: super::space_view(&info),
            embedded_broker,
            recovery_proposal: proposal,
            recovery_note,
            consent: crate::consent::standing(&endpoint).await?,
            classes: context.current_classes().await,
        },
    )
}
