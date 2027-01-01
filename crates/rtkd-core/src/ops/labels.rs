//! Thin local API assembly for PRD §3.5, §7.5, and §7.10; the SDK owns every decision.
use super::*;
/// The ledger can describe only disclosures held here. Replace its live link counts
/// from a single sequencer observation without importing any pre-admission evidence.
pub(super) async fn room_links(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
    exported: &mut rtk_labels::ledger::ExportedObjects,
) -> Result<std::collections::BTreeMap<rtk_types::LinkId, rtk_links::endpoint::LiveLink>> {
    let live = runtime
        .sequencer_for(space)
        .await?
        .link_inventory(space)
        .await
        .map_err(domain)?;
    exported.set_live_links(live.values().map(|item| item.level));
    Ok(live)
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    if matches!(
        &request,
        Request::SpaceLabelsSet(_)
            | Request::EgressPublish(_)
            | Request::EgressRefresh(_)
            | Request::AdmissionReattest(_)
    ) {
        runtime
            .sequencer()
            .await?
            .refresh_authority()
            .await
            .map_err(domain)?;
    }
    match request {
        Request::SpaceInventory(input) => {
            if let Err(e) = runtime.refresh_operator_labels(input.space).await
                && !matches!(
                    e.outcome(),
                    Outcome::TargetUnavailable | Outcome::JournalUnavailable | Outcome::TimedOut
                )
            {
                return Err(e);
            }
            let missing = super::security::synchronize(&runtime, &[input.space]).await;
            let mut inventory = endpoint
                .space_inventories(input.space)
                .await
                .map_err(domain)?;
            let links = room_links(&runtime, input.space, &mut inventory.exported).await;
            let mut exported_objects = inventory.exported.render();
            for (registration, at) in inventory.ping_responses {
                exported_objects.push_str(&format!("\nThe broker saw a 2xx response for ping {registration} at {}. What the sink did next is unknown.", rtk_labels::ux::when(at)));
            }
            for warning in missing {
                exported_objects.push('\n');
                exported_objects.push_str(&warning);
            }
            match links {
                Ok(live) => {
                    if live
                        .values()
                        .any(|link| link.level == rtk_types::LinkLevel::L3)
                    {
                        exported_objects.push_str("\nL3 registrations still require the gateway’s checks for each reader.");
                    }
                    inventory.shorteners.retain(|id, _| live.contains_key(id));
                    for (id, link) in live {
                        exported_objects.push_str(&format!(
                            "\n{id} {} {:?} {:?}, {}, expires {}",
                            link.level,
                            link.verb,
                            link.mode,
                            link.audience(),
                            link.expiry.rfc3339()
                        ));
                    }
                }
                Err(error) => exported_objects.push_str(&format!(
                    "\nLive links unverified ({}). Counts reflect local disclosures only.",
                    error.outcome()
                )),
            }
            crate::api::completed(
                operation,
                rtk_api::dto::SpaceInventoryResult {
                    declared_destinations: {
                        let mut text = inventory.plaintext.render();
                        for (link, origin) in &inventory.shorteners {
                            text.push_str(&format!(
                                "\n{link} {}",
                                rtk_links::machine::shortener_notice(origin)
                            ));
                        }
                        for event in &inventory.egress_changes {
                            for path in &event.paths {
                                text.push_str(&format!(
                                    "\nAt sequence {}, member {} on device {} added {path}.",
                                    event.sequence.0, event.member, event.device
                                ));
                            }
                        }
                        text
                    },
                    operator_statements: inventory.operator_statements,
                    egress_declarations: inventory
                        .declarations
                        .into_iter()
                        .map(|(sequence, declaration)| {
                            Ok(rtk_api::dto::SequencedEgressView {
                                sequence,
                                declaration: rtk_api::dto::Rce::new(&declaration)
                                    .map_err(domain)?,
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                    egress_changes: inventory
                        .egress_changes
                        .into_iter()
                        .map(|event| {
                            Ok(rtk_api::dto::EgressExpansionView {
                                member: event.member,
                                device: event.device,
                                sequence: event.sequence,
                                added: event
                                    .added
                                    .into_keys()
                                    .map(|id| rtk_api::dto::Rce::new(&id).map_err(domain))
                                    .collect::<Result<Vec<_>>>()?,
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                    roster: rtk_api::dto::Rce::new(&inventory.roster).map_err(domain)?,
                    history: rtk_api::dto::Rce::new(&inventory.history).map_err(domain)?,
                    exported_objects,
                    declarations: inventory
                        .plaintext
                        .members
                        .into_iter()
                        .map(|d| rtk_api::dto::DeclarationStatus {
                            principal: d.member,
                            device: d.device,
                            freshness: match d.freshness {
                                rtk_labels::inventory::DeclarationFreshness::Current => "current",
                                rtk_labels::inventory::DeclarationFreshness::Stale => "stale",
                                rtk_labels::inventory::DeclarationFreshness::Missing => "missing",
                            }
                            .into(),
                            age: d.age,
                            assurance: d.assurance.map(|a| {
                                match a {
                                    rtk_labels::inventory::EgressAssurance::Declared => "declared",
                                    rtk_labels::inventory::EgressAssurance::LocallyEnforced => {
                                        "locally-enforced"
                                    }
                                }
                                .into()
                            }),
                            org_signature: d.org_signature.map(|s| s.as_str().to_owned()),
                        })
                        .collect(),
                    reductions: inventory
                        .combinations
                        .reductions
                        .into_iter()
                        .map(|r| format!("{}: {}", r.id, r.description))
                        .collect(),
                },
            )
        }
        Request::SpaceLabelsSet(input) => {
            let change = rtk_sdk::space_management::PolicyChange {
                labels: Some(input.policy.decode().map_err(domain)?),
                ..Default::default()
            };
            super::space::commit_policy(
                operation,
                input.space,
                input.if_generation,
                change,
                &runtime,
            )
            .await
        }
        Request::EgressPrepareJoin(input) => {
            let declaration = input.declaration.decode().map_err(domain)?;
            if declaration.space != input.space {
                return Err(Error::malformed("declaration space mismatch"));
            }
            if input.org_attestation.is_some() {
                return Err(Error::malformed("join declaration is signed by its member"));
            }
            endpoint
                .prepare_join_egress(declaration)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, rtk_api::dto::Empty {})
        }
        Request::EgressPublish(input) => {
            let d = input.declaration.decode().map_err(domain)?;
            let space = d.space;
            if space != input.space {
                return Err(Error::malformed("declaration space mismatch"));
            }
            let org = input
                .org_attestation
                .map(|v| v.decode())
                .transpose()
                .map_err(domain)?;
            let outbox = endpoint
                .publish_egress_declaration(d, org)
                .await
                .map_err(domain)?;
            let seq = runtime
                .sequencer_for(input.space)
                .await?
                .wait_accepted(outbox, std::time::Duration::from_secs(30))
                .await
                .map_err(domain)?;
            committed(operation, endpoint, space, seq).await
        }
        Request::EgressRefresh(input) => {
            let models = input.models.map(|models| {
                models
                    .into_iter()
                    .map(|model| match model.trim() {
                        "local" => rtk_sdk::StatedModel::Local,
                        name => rtk_sdk::StatedModel::Provider(name.to_owned()),
                    })
                    .collect()
            });
            let signed = input
                .org_attestations
                .into_iter()
                .map(|signed| signed.decode())
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(domain)?;
            let given = !signed.is_empty();
            let outbox = endpoint
                .declare_egress(input.space, models, signed)
                .await
                .map_err(domain)?;
            let seq = runtime
                .sequencer_for(input.space)
                .await?
                .wait_accepted(outbox, std::time::Duration::from_secs(30))
                .await
                .map_err(domain)?;
            let confined = runtime
                .device_classes()
                .await
                .is_some_and(|classes| classes.enforcement == rtk_types::EnforcementClass::X2);
            let info = endpoint.space_info(input.space).await.map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::EgressRefreshResult {
                    generation: info.policy_generation,
                    seq,
                    next_step: (given && !confined).then(|| UNCONFINED.to_owned()),
                },
            )
        }
        Request::EgressAcknowledge(input) => {
            let id = endpoint
                .propose_egress_acknowledgment(input.space)
                .await
                .map_err(domain)?;
            let proposal = endpoint.proposal(id).await.map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::ProposalView {
                    proposal: rtk_api::dto::Rce::new(&proposal.proposal).map_err(domain)?,
                },
            )
        }
        Request::AdmissionReattest(input) => {
            if !input.out_of_band_verified {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "out-of-band verification required",
                ));
            }
            let outbox = endpoint
                .reattest_admission(input.space, input.device)
                .await
                .map_err(domain)?;
            let seq = runtime
                .sequencer_for(input.space)
                .await?
                .wait_accepted(outbox, std::time::Duration::from_secs(30))
                .await
                .map_err(domain)?;
            committed(operation, endpoint, input.space, seq).await
        }
        Request::DisclosureDetail(input) => {
            let detail = endpoint
                .disclosure_detail(input.space, input.ledger.into())
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::DisclosureDetailResult {
                    detail: rtk_api::dto::Rce::new(&detail).map_err(domain)?,
                },
            )
        }
        _ => Err(Error::malformed("label operation mismatch")),
    }
}
/// What the signer of a declaration hears where the device cannot say that its agents are confined.
const UNCONFINED: &str = "The declaration is out, but the organization's signature does not count yet: this device's agents are not known to run confined (class X2), so the members read \"declared\". On a Linux user install, give each agent of this account a command and a workspace in its daemon.toml, leave confined at its default, set neither terminal nor file_drop, and restart the daemon. If a program outside confinement ever acted as one of them, run rtk custodian rotate after that. The device then says so by itself within about two minutes, and nothing has to be signed again. Check org_signature in rtk space inventory.";

async fn committed(
    operation: OperationId,
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    seq: rtk_types::Seq,
) -> Result<Value> {
    let info = endpoint.space_info(space).await.map_err(domain)?;
    crate::api::completed(
        operation,
        rtk_api::dto::Committed {
            generation: info.policy_generation,
            seq,
        },
    )
}
