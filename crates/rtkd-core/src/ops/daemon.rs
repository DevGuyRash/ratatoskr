use super::*;
use rtk_env::log::{Step, note};
use std::sync::atomic::{AtomicBool, Ordering};

/// Shutdown of the endpoint supervisor is owned by `rtkd run`, never by a detached task.
#[derive(Clone)]
pub struct Lifecycle {
    #[cfg(all(any(unix, windows), feature = "egress-proxy"))]
    pub(crate) approvals: crate::secret_run::implementation::PendingApprovals,
    endpoint_running: Arc<AtomicBool>,
    veiled_available: Arc<AtomicBool>,
    custody_failure: Arc<std::sync::Mutex<Option<String>>>,
    pub shutdown: tokio_util::sync::CancellationToken,
    /// What an ordinary install's custodian earns for the daemon's own work (§17.5).
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub confinement: Arc<std::sync::OnceLock<Arc<crate::custody::ConfinedPeer>>>,
    pub(super) reminders: Arc<tokio::sync::Notify>,
    /// What each local agent's adapter is doing.
    pub(crate) adapters: Arc<crate::agent::Adapters>,
    /// Asks for an introduction pass now, by whoever waits for one to finish.
    pub(super) introductions: Arc<tokio::sync::Notify>,
}
impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            #[cfg(all(any(unix, windows), feature = "egress-proxy"))]
            approvals: Default::default(),
            endpoint_running: Arc::new(AtomicBool::new(true)),
            veiled_available: Default::default(),
            custody_failure: Default::default(),
            shutdown: Default::default(),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            confinement: Default::default(),
            reminders: Default::default(),
            adapters: Default::default(),
            introductions: Default::default(),
        }
    }
}
impl Lifecycle {
    pub(crate) fn custody_failure(&self) -> Option<String> {
        self.custody_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn veiled_unavailable(&self) -> bool {
        !self.veiled_available.load(Ordering::Acquire)
    }

    /// Whether veiled use is unavailable. Only the installation's own
    /// device provisions its local custodian. It can repeat this after a
    /// lost answer without creating a second device.
    pub async fn prepare_custody(&self, peer: &CustodianPeer, endpoint: &EndpointRuntime) -> bool {
        let check = async {
            if let CustodianPeer::Local(role) = peer {
                role.clone().first_start().await?;
                peer.provision(endpoint).await?;
            }
            peer.describe().await
        };
        let result = tokio::time::timeout(
            crate::supervisor::RestartPolicy::default().call_timeout,
            check,
        )
        .await
        .unwrap_or_else(|_| {
            Err(Error::refused(
                Outcome::TimedOut,
                "custodian startup deadline",
            ))
        });
        let mut failure = self
            .custody_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let unavailable = match result {
            Ok(info) => {
                if failure.take().is_some() {
                    note!(Info, Step::Custodian, "custodian available again");
                }
                if let Some(reason) = info.veiled_unavailable() {
                    note!(
                        Warn,
                        Step::Custodian,
                        "veiled use is unavailable",
                        development_detail = reason.to_owned()
                    );
                    true
                } else {
                    false
                }
            }
            Err(error) => {
                let reason = format!(
                    "The custodian is unavailable ({error}). Messages still work. The daemon will retry."
                );
                if failure.as_ref() != Some(&reason) {
                    note!(
                        Warn,
                        Step::Custodian,
                        "secrets unavailable",
                        outcome = error.outcome()
                    );
                    *failure = Some(reason);
                }
                true
            }
        };
        self.veiled_available.store(!unavailable, Ordering::Release);
        unavailable
    }

    pub(super) fn require_endpoint(&self) -> Result<()> {
        if !self.endpoint_running.load(Ordering::Acquire) {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "endpoint stopped",
            ));
        }
        Ok(())
    }
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match (operation, request) {
        (OperationId::DaemonStatus, Request::DaemonStatus(_)) => status(operation, &context).await,
        (OperationId::DaemonStart, Request::DaemonStart(input)) => {
            match input.role {
                rtk_api::dto::DaemonRole::Endpoint => context.lifecycle.require_endpoint()?,
                rtk_api::dto::DaemonRole::Custodian => {
                    let mut peer = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Custodian)
                        .map(|(_, handle)| handle.clone())
                        .ok_or_else(|| Error::refused(Outcome::NotFound, "configured custodian"))?;
                    peer.start().await?;
                }
                rtk_api::dto::DaemonRole::Broker => {
                    if let Some((_, peer)) = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Broker)
                    {
                        peer.clone().start().await?;
                    } else {
                        context.endpoint()?.start_embedded_broker().await?;
                        context.agents.attach().await;
                    }
                }
                _ => return Err(Error::refused(Outcome::NotFound, "configured daemon role")),
            }
            status(operation, &context).await
        }
        (OperationId::DaemonStop, Request::DaemonStop(input)) => {
            match input.role {
                rtk_api::dto::DaemonRole::Endpoint => {
                    context
                        .lifecycle
                        .endpoint_running
                        .store(false, Ordering::Release);
                    context.lifecycle.shutdown.cancel();
                }
                rtk_api::dto::DaemonRole::Custodian => {
                    let mut peer = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Custodian)
                        .map(|(_, handle)| handle.clone())
                        .ok_or_else(|| Error::refused(Outcome::NotFound, "configured custodian"))?;
                    peer.stop().await?;
                }
                rtk_api::dto::DaemonRole::Broker => {
                    if let Some((_, peer)) = context
                        .peers
                        .iter()
                        .find(|(role, _)| *role == ProcessRole::Broker)
                    {
                        peer.clone().stop().await?;
                    } else {
                        context.endpoint()?.stop_embedded_broker().await?;
                    }
                }
                _ => return Err(Error::refused(Outcome::NotFound, "configured daemon role")),
            }
            status(operation, &context).await
        }
        (OperationId::Install, Request::Install(input)) => {
            if input.system {
                // Service identities need the administrator's consent, which a running daemon,
                // under the user's own account, cannot give (§17.5).
                return Err(if cfg!(windows) {
                    Error::denied(
                        "a system install needs an administrator: run `rtk install --system` with the released `rtkd` in an elevated terminal",
                    )
                } else if cfg!(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd"
                )) {
                    Error::denied(
                        "a system install needs root: run `rtk install --system` with the released `rtkd` as root",
                    )
                } else {
                    Error::absent("system service installation on this platform")
                });
            }
            crate::user_service::install(&context.state_dir).await?;
            crate::api::completed(operation, rtk_api::dto::Empty {})
        }
        (OperationId::Pair, Request::Pair(_)) => crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no-vetting-record:cpace"),
        ),
        _ => Err(Error::malformed("daemon operation mismatch")),
    }
}
async fn status(operation: OperationId, context: &DispatchContext) -> Result<Value> {
    let mut running = context.running.clone();
    let mut secrets_unavailable = context.lifecycle.custody_failure();
    if context.lifecycle.require_endpoint().is_err() {
        running.retain(|role| *role != rtk_api::dto::DaemonRole::Endpoint);
    }
    for (role, peer) in &context.peers {
        let daemon_role = match role {
            ProcessRole::Custodian => Some(rtk_api::dto::DaemonRole::Custodian),
            ProcessRole::Authority => Some(rtk_api::dto::DaemonRole::Authority),
            ProcessRole::Broker => Some(rtk_api::dto::DaemonRole::Broker),
            _ => None,
        };
        if let Some(role) = daemon_role {
            running.retain(|candidate| candidate != &role);
            if peer.check().is_ok() {
                running.push(role);
            } else if role == rtk_api::dto::DaemonRole::Custodian && secrets_unavailable.is_none() {
                secrets_unavailable = Some(format!(
                    "The custodian is not running ({:?}). Messages still work.",
                    peer.state()
                ));
            }
        }
    }
    let mut custodian_confinement = None;
    // An installed custodian is its own service: it runs if it answers its client.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if let Some(peer @ crate::custody::CustodianPeer::Service(_)) = &context.custodian {
        running.retain(|role| *role != rtk_api::dto::DaemonRole::Custodian);
        match peer.describe().await {
            Ok(info) => {
                custodian_confinement = info.service_confinement.clone();
                running.push(rtk_api::dto::DaemonRole::Custodian);
            }
            Err(error) => {
                secrets_unavailable =
                    Some(format!("The installed custodian is unavailable ({error})."))
            }
        }
    }
    if !context
        .peers
        .iter()
        .any(|(role, _)| *role == ProcessRole::Broker)
    {
        running.retain(|role| *role != rtk_api::dto::DaemonRole::Broker);
    }
    let mut held = None;
    let mut rejoining = Vec::new();
    let mut removals = Vec::new();
    let mut unpublished = Vec::new();
    if let Some(endpoint) = &context.endpoint {
        if !running.contains(&rtk_api::dto::DaemonRole::Broker)
            && endpoint.sequencer().await.is_ok()
        {
            running.push(rtk_api::dto::DaemonRole::Broker);
        }
        removals = recent_removals(endpoint).await?;
        unpublished = unpublished_spaces(endpoint).await?;
        rejoining = endpoint
            .endpoint()
            .awaited_readmissions()
            .await
            .map_err(domain)?;
        // A broker client that stopped at something it could not handle, a delivery it could not
        // apply, a queued message it could not prepare or a step of its session it could not take,
        // is the operator's to see (PRD P8, §21.3): the retry is bounded, and the bound ends in
        // this report, not in silence.
        held = match endpoint.broker_status().await {
            Some(rtk_sdk::ClientStatus::DeliveryHeld {
                space,
                seq,
                outcome,
            }) => Some(rtk_api::dto::Held::Delivery {
                space,
                seq,
                outcome,
            }),
            Some(rtk_sdk::ClientStatus::SendHeld {
                space,
                entry,
                outcome,
            }) => Some(rtk_api::dto::Held::Send {
                space,
                entry: entry.map(|entry| rtk_api::dto::OutboxId(entry.0)),
                outcome,
            }),
            Some(rtk_sdk::ClientStatus::SessionHeld { step, outcome }) => {
                Some(rtk_api::dto::Held::Session {
                    step: match step {
                        rtk_sdk::SessionStep::Start => rtk_api::dto::SessionStep::Start,
                        rtk_sdk::SessionStep::Resume => rtk_api::dto::SessionStep::Resume,
                        rtk_sdk::SessionStep::Reports => rtk_api::dto::SessionStep::Reports,
                    },
                    outcome,
                })
            }
            // Or a position the broker says burned without proving it.
            _ => endpoint
                .endpoint()
                .unproven_burn()
                .await
                .map_err(domain)?
                .map(|(space, seq, outcome)| rtk_api::dto::Held::Delivery {
                    space,
                    seq,
                    outcome,
                }),
        };
    }
    let clock = context
        .endpoint
        .as_ref()
        .and_then(|endpoint| endpoint.endpoint().clock_difference())
        .map(|(by, ahead)| rtk_api::dto::ClockDifference { by, ahead });
    let mut expiring: Vec<rtk_api::dto::Expiring> = Vec::new();
    let (mut foreign_codes, mut accepted_codes) = (Vec::new(), Vec::new());
    let mut identity_alerts = Vec::new();
    let mut stopped: Vec<rtk_api::dto::StoppedSpace> = Vec::new();
    for agent in context
        .endpoint
        .iter()
        .cloned()
        .chain(context.agents.endpoints().await)
    {
        for overdue in crate::renewal::overdue(&agent).await {
            if !expiring.contains(&overdue) {
                expiring.push(overdue);
            }
        }
        stopped.extend(crate::contradictions::stopped(&agent).await?);
        let accepted = agent.endpoint().accepted_first_codes().await;
        for code in accepted.map_err(domain)? {
            let mut description = code.describe();
            if agent
                .endpoint()
                .recovery_registration_matches()
                .await
                .map_err(domain)?
                == Some(false)
            {
                description.push(' ');
                description.push_str(crate::recovery::DIFFERENT_CODE);
            }
            accepted_codes.push(rtk_api::dto::AcceptedRecoveryCode {
                principal: agent.principal(),
                description,
            });
        }
        let watched = agent.endpoint().transparency_status().await;
        let watched = watched.map_err(domain)?;
        let mut codes = Vec::new();
        for alert in &watched.alerts {
            if matches!(alert, rtk_kt::MonitorAlert::UnexpectedRecoveryKey { .. }) {
                let id = rtk_sdk::alert_id(alert).map_err(domain)?;
                codes.push(id.clone());
                foreign_codes.push(rtk_api::dto::ForeignRecoveryCode {
                    principal: agent.principal(),
                    alert: id,
                    description: rtk_sdk::describe_alert(alert),
                });
            }
        }
        for alert in super::device::alerts(&watched)? {
            if codes.contains(&alert.id) {
                continue;
            }
            let forked =
                (watched.forks.iter()).any(|fork| fork.id().is_ok_and(|id| id == alert.id));
            identity_alerts.push(rtk_api::dto::IdentityWarning {
                principal: agent.principal(),
                remedy: if forked { FORKED_LOG } else { NOT_DONE_HERE }.into(),
                alert: alert.id,
                description: alert.description,
            });
        }
    }
    let mut org_roots = Vec::new();
    if let Some(endpoint) = &context.endpoint
        && let Ok(server) = endpoint.broker_origin().await
    {
        let differences = endpoint.endpoint().org_root_differences().await;
        for other in differences.map_err(domain)? {
            org_roots.push(rtk_api::dto::OrgRootDifference {
                org: other.org,
                server: server.clone(),
                root: data_encoding::HEXLOWER.encode(&other.root.to_bytes()),
                generation: other.generation,
                server_behind: other.broker_behind,
                remedy: if other.broker_behind {
                    "whoever runs the server installs the organization's present root there with `rtkd org-root install --anchor <file>` and restarts it; a rotation, or a root declared stolen, can also be brought to it with `rtk org-root apply`"
                } else {
                    "ask the organization's operator for the present root and its fingerprint, and pin it here with `rtkd org-root repin`"
                }
                .into(),
            });
        }
    }
    let (partners, partners_refused) = match &context.endpoint {
        Some(endpoint) => partner_organizations(endpoint).await?,
        None => Default::default(),
    };
    let custodian_partners_refused = match &context.custodian {
        Some(peer) => custodian_partners(peer, !partners.is_empty()).await,
        None => None,
    };
    crate::api::completed(
        operation,
        rtk_api::dto::DaemonStatus {
            service_confinement: rtk_ipc::service_confinement(),
            custodian_confinement,
            probation: match &context.endpoint {
                Some(runtime) => runtime
                    .endpoint()
                    .own_probation()
                    .await
                    .map_err(domain)?
                    .map(|own| rtk_api::dto::Probation {
                        since: own.since,
                        note: own.to_string(),
                    }),
                None => None,
            },
            device_checkpoint: match &context.endpoint {
                Some(runtime) => {
                    let (local, broker, member, regressed) = runtime
                        .endpoint()
                        .device_checkpoint()
                        .await
                        .map_err(domain)?;
                    Some(rtk_api::dto::DeviceCheckpoint {
                        local,
                        broker,
                        member,
                        regressed,
                    })
                }
                None => None,
            },
            mirror_waits: {
                #[cfg(feature = "notify")]
                if context.state_dir.join("bridge-role/bridge.db").is_file() {
                    crate::bridge_role::store(context)?
                        .mirror_waits()
                        .await
                        .map_err(domain)?
                        .into_iter()
                        .map(|(registration, since, outcome)| rtk_api::dto::MirrorWait {
                            registration,
                            since,
                            outcome,
                        })
                        .collect()
                } else {
                    Vec::new()
                }
                #[cfg(not(feature = "notify"))]
                Vec::new()
            },
            reply_review: match &context.endpoint {
                Some(endpoint) => endpoint.endpoint().reply_review().await.map_err(domain)?,
                None => None,
            },
            retirement_overdue: context
                .endpoint
                .as_ref()
                .is_some_and(|e| e.endpoint().disclosure_retirement_overdue())
                || context.agents.disclosure_retirement_overdue().await,
            running,
            chip_unused: rtk_crypto::FileKeyStore::chip_unused(
                &context.state_dir.join("endpoint/keys.rce"),
            )
            .map_err(domain)?,
            secrets_unavailable,
            server_restricted: match &context.endpoint {
                Some(runtime) => runtime
                    .endpoint()
                    .server_restriction()
                    .await
                    .map_err(domain)?,
                None => None,
            },
            classes: context.current_classes().await,
            held,
            expiring,
            clock,
            rejoining,
            removals,
            unpublished,
            stopped,
            org_roots,
            partners,
            partners_refused,
            custodian_partners_refused,
            foreign_codes,
            accepted_codes,
            identity_alerts,
        },
    )
}

const NOT_DONE_HERE: &str = "If you did it on another device of yours, accept it with `rtk device accept-alerts`. If you did not, somebody else acts in your name, or the server or the organization's authority says so falsely: accept nothing, remove a device you do not know with `rtk device revoke` from another one of yours, and tell whoever runs the organization, outside this server.";
const FORKED_LOG: &str = "Whoever runs the log showed two histories. Tell the members and whoever runs the organization, outside this server, and compare the roots. Until independent witnesses settle it, nobody new is admitted here.";

/// How long the status tells of a removal after this device learned of it.
const REMOVAL_TOLD: rtk_types::DurationMs = rtk_types::DurationMs::from_days(7);

/// The spaces this device was taken out of that its person may not have heard of yet, and those
/// whose server alone says so. Whoever left by themself knows.
async fn recent_removals(endpoint: &EndpointRuntime) -> Result<Vec<rtk_api::dto::RemovedFrom>> {
    use rtk_sdk::{Removal, RemovalCause};
    let now = endpoint.endpoint().now();
    let known = endpoint.endpoint().removals().await.map_err(domain)?;
    let told = known.into_iter().filter(|(.., removal)| match removal {
        Removal::Signed(signed) => {
            signed.cause != RemovalCause::Left
                && now < signed.learned_at.saturating_add(REMOVAL_TOLD)
        }
        Removal::BrokerSays => true,
    });
    Ok(told
        .map(|(space, name, removal)| rtk_api::dto::RemovedFrom {
            space,
            name,
            removal: super::removal_view(&removal),
        })
        .collect())
}

/// The spaces made here whose publication failed. One whose first try is still under way is not told.
async fn unpublished_spaces(
    endpoint: &EndpointRuntime,
) -> Result<Vec<rtk_api::dto::UnpublishedSpace>> {
    let waiting = endpoint.endpoint().unpublished_spaces().await;
    Ok(waiting
        .map_err(domain)?
        .into_iter()
        .filter_map(|waiting| {
            let outcome = waiting.failed?;
            let remedy = if outcome == Outcome::PolicyDenied {
                "the server refuses it. The daemon still tries again now and then. Ask the server's operator why, or make a new space"
            } else {
                "the daemon tries again by itself, at the latest every ten minutes. If it stays so, check the connection to the server and ask its operator"
            };
            Some(rtk_api::dto::UnpublishedSpace {
                space: waiting.space,
                name: waiting.name,
                outcome,
                remedy: remedy.into(),
            })
        })
        .collect())
}

/// The endpoint cannot speak for the custodian, which can run under a
/// different root or on a separate host (§18.1).
async fn custodian_partners(
    peer: &CustodianPeer,
    expected: bool,
) -> Option<rtk_api::dto::PartnersRefused> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let outcome = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        peer.gate(GateCall::PartnerStatus),
    )
    .await
    {
        Ok(Ok(
            GateAnswer::PartnerStatus {
                refused: Some(outcome),
                ..
            }
            | GateAnswer::Refused(outcome),
        )) => outcome,
        Ok(Ok(GateAnswer::PartnerStatus {
            listed,
            refused: None,
        })) => {
            if listed || !expected {
                return None;
            }
            Outcome::NotFound
        }
        Ok(Err(error)) => error.outcome(),
        Ok(Ok(_)) => Outcome::Malformed,
        Err(_) => Outcome::TimedOut,
    };
    let remedy = match outcome {
        Outcome::PolicyInputStale => {
            "Check the custodian host clock and the date of its installed list. The custodian retries a future date."
        }
        Outcome::NotFound | Outcome::Malformed => {
            "Install a readable signed partner list on the custodian host and restart the custodian."
        }
        Outcome::TimedOut | Outcome::TargetUnavailable => {
            "The custodian could not report its decision. Check its connection and retry."
        }
        _ => {
            "Check the custodian host's organization root and reinstall a list signed by that root. Restart the custodian."
        }
    };
    Some(rtk_api::dto::PartnersRefused {
        outcome,
        remedy: remedy.into(),
    })
}

/// The partners the installed list names, or why it does not count (§18.1).
async fn partner_organizations(
    endpoint: &EndpointRuntime,
) -> Result<(
    Vec<rtk_api::dto::PartnerOrganization>,
    Option<rtk_api::dto::PartnersRefused>,
)> {
    let trusted = endpoint.endpoint().partners().await.map_err(domain)?;
    Ok(match trusted {
        Ok(partners) => {
            let partners = partners
                .into_iter()
                .map(|partner| rtk_api::dto::PartnerOrganization {
                    org: partner.org,
                    domain: partner.domain,
                    witnesses: u32::try_from(partner.witnesses).unwrap_or(u32::MAX),
                    contradicted: partner.contradicted,
                })
                .collect();
            (partners, None)
        }
        Err(outcome) => {
            let remedy = match outcome {
                Outcome::PolicyInputStale => {
                    "check the root pin and both clocks. If this machine's clock was behind, the list counts again soon after you set it right, or at the next restart of the daemon. If the list is dated ahead or an older one, sign a newer list with `rtkd org-root partners`. To clear an accepted future date, install a freshly signed empty list first and restart the daemon within five minutes of signing it. If the root was compromised, pin its replacement before signing"
                }
                Outcome::Malformed => {
                    "the list names this organization's own domain, or one domain twice: have the operator find out whose it is and sign a list without the other"
                }
                _ => {
                    "the organization's present root did not sign this list: have the operator sign it again with `rtkd org-root partners`, install it with `rtk install --partner-orgs`, and restart the daemon"
                }
            };
            let refused = rtk_api::dto::PartnersRefused {
                outcome,
                remedy: remedy.into(),
            };
            (Vec::new(), Some(refused))
        }
    })
}

/// T-CELL's cell init (§7.11), shipped beside `rtkd`.
pub(crate) const CELL_INIT: &str = "rtk-cell-init";
