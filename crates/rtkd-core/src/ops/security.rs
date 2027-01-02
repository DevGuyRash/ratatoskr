//! The security answers of PRD §20, each read from the state that decides it. The endpoint, the
//! custodian and the sequencer own the facts and `rtk_labels::ux` the words; this module asks
//! them and names what they could not establish.
use super::*;
use rtk_api::dto::SecurityQuestion;
use rtk_labels::SecurityAnswer;
use rtk_labels::ux;
use std::collections::BTreeSet;
use std::time::Duration;

/// How long `outcome-unknown` spends reading evidence journals before it answers with the
/// spaces it did not reach named.
const EVIDENCE_WAIT: Duration = Duration::from_secs(30);

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let Request::SecurityAnswer(question) = request else {
        return Err(Error::malformed("security operation mismatch"));
    };
    let answer = answer(question, &context).await?;
    crate::api::completed(operation, answer)
}

async fn answer(question: SecurityQuestion, context: &DispatchContext) -> Result<SecurityAnswer> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    Ok(match question {
        SecurityQuestion::DeviceOrigin { device } => device_origin(&runtime, device).await?,
        SecurityQuestion::Growth { space } => SecurityAnswer::pre_send(
            endpoint
                .growth_since_last_send(space)
                .await
                .map_err(domain)?,
        ),
        SecurityQuestion::Readers { space } => readers(&runtime, space).await?,
        SecurityQuestion::TwoPerson { space } => {
            SecurityAnswer::conversation(endpoint.conversation(space).await.map_err(domain)?)
        }
        SecurityQuestion::Visibility { space: Some(space) } => visibility(&runtime, space).await?,
        SecurityQuestion::Visibility { space: None } => own_visibility(&runtime).await?,
        SecurityQuestion::Disclosures { message } => {
            let evidence = synchronize(&runtime, &[message.space]).await;
            SecurityAnswer::disclosure(
                endpoint
                    .message_disclosures(message)
                    .await
                    .map_err(domain)?,
            )
            .without(evidence)
        }
        SecurityQuestion::Link { link } => link_panel(&runtime, link).await?,
        SecurityQuestion::Secret { handle } => secret(context, handle).await?,
        SecurityQuestion::Consent {} => consent(&runtime).await?,
        SecurityQuestion::ConsentLoosening {} => {
            let keys = endpoint.controller_separation().await.map_err(domain)?;
            SecurityAnswer::consent_self_loosening(weakest(&keys))
        }
        SecurityQuestion::Controller {} => controller(&runtime).await?,
        SecurityQuestion::Keys {} => keys(context, &runtime).await?,
        SecurityQuestion::Verification { space } => {
            SecurityAnswer::verification(endpoint.verification_answer(space).await.map_err(domain)?)
        }
        SecurityQuestion::Burn { message } => {
            endpoint.message_trace(message).await.map_err(domain)?;
            let missing = synchronize(&runtime, &[message.space]).await;
            SecurityAnswer::burn(endpoint.burn_consequences(message).await.map_err(domain)?)
                .without(missing)
        }
        SecurityQuestion::Revocation { revocation } => {
            self::revocation(context, &runtime, revocation.into()).await?
        }
        SecurityQuestion::RecoveryLoss {} => recovery_loss(context, &runtime).await?,
        SecurityQuestion::OutcomeUnknown { space } => {
            let spaces = match space {
                Some(space) => {
                    endpoint.space_position(space).await.map_err(domain)?;
                    vec![space]
                }
                None => endpoint.spaces().await.map_err(domain)?,
            };
            let missing = synchronize(&runtime, &spaces).await;
            let inbox = endpoint.unknown_effects(space).await.map_err(domain)?;
            let unplaced = (inbox.unplaced > 0).then(|| {
                format!(
                    "how {} other attempted effect{} ended: the request is not held here",
                    inbox.unplaced,
                    if inbox.unplaced == 1 { "" } else { "s" }
                )
            });
            SecurityAnswer::outcome_unknown(inbox)
                .without(missing)
                .without(unplaced)
        }
        SecurityQuestion::Guarantee { space, guarantee } => {
            let evidence = context.config.verified_evidence(&context.state_dir).await?;
            let observed =
                super::diagnostics::diagnostic_endpoint(context, endpoint, Some(space)).await;
            guarantees(&observed, space, guarantee, evidence.as_ref()).await?
        }
    })
}

/// Read the evidence journals of `spaces`, and name those that could not be read: effects of
/// other executors there may be missing from an answer built on what is held here.
pub(super) async fn synchronize(
    runtime: &EndpointRuntime,
    spaces: &[rtk_types::SpaceId],
) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + EVIDENCE_WAIT;
    let missing = |space: &rtk_types::SpaceId, why: Outcome| {
        format!(
            "the evidence journal of {space} was not read ({why}): what other executors did there since it last was is not included"
        )
    };
    let mut unread = Vec::new();
    for space in spaces {
        let client = match runtime.sequencer_for(*space).await {
            Ok(client) => client,
            Err(error) => {
                unread.push(missing(space, error.outcome()));
                continue;
            }
        };
        match tokio::time::timeout_at(deadline, client.synchronize_evidence(*space)).await {
            Ok(Ok(())) => {
                match tokio::time::timeout_at(deadline, client.refresh_disclosure_links(*space))
                    .await
                {
                    Ok(Ok(())) => {}
                    _ => unread.push(format!(
                        "link observations for {space} could not be refreshed"
                    )),
                }
            }
            Ok(Err(error)) => unread.push(missing(space, error.outcome())),
            Err(_) => unread.push(missing(space, Outcome::TimedOut)),
        }
    }
    unread
}

async fn readers(runtime: &EndpointRuntime, space: rtk_types::SpaceId) -> Result<SecurityAnswer> {
    let mut unknown = Vec::new();
    if let Err(error) = runtime.refresh_operator_labels(space).await {
        unknown.push(format!(
            "whether the operator changed its statement since it was last read ({})",
            error.outcome()
        ));
    }
    let mut inventory = runtime
        .endpoint()
        .space_inventories(space)
        .await
        .map_err(domain)?;
    if let Err(error) = super::labels::room_links(runtime, space, &mut inventory.exported).await {
        unknown.push(format!("current live links ({})", error.outcome()));
    }
    unknown.extend(
        inventory
            .plaintext
            .members
            .iter()
            .filter(|member| {
                member.freshness != rtk_labels::inventory::DeclarationFreshness::Current
            })
            .map(|member| {
                format!(
                    "where device {} of {} sends what it reads: it has no current declaration",
                    member.device, member.member
                )
            }),
    );
    rtk_env::note!(
        Debug,
        rtk_env::log::Step::Disclosure,
        "file metadata follows the submission and transfer paths independently of any operator statement",
        space,
        statements = inventory.operator_statements.len()
    );
    Ok(SecurityAnswer::confidentiality(
        space,
        &inventory.current,
        &inventory.history,
        &inventory.roster,
        &inventory.plaintext,
        &inventory.exported,
        inventory.operator_statements,
    )
    .without(unknown))
}

/// Recoveries and re-issues are events of a principal's journal. This principal's own is read
/// now; another's is known as far as it reached this device, so what may be missing is said.
async fn device_origin(
    runtime: &EndpointRuntime,
    device: rtk_types::DeviceId,
) -> Result<SecurityAnswer> {
    let endpoint = runtime.endpoint();
    let read = match runtime.sequencer().await {
        Ok(client) => endpoint.sync_identity(&client).await.err().map(domain),
        Err(error) => Some(error),
    };
    let answer = endpoint.device_origin(device).await.map_err(domain)?;
    let unknown = if answer.principal != runtime.principal() {
        Some(format!(
            "a recovery or re-issue of {} that has not reached this device",
            answer.principal
        ))
    } else {
        read.map(|error| {
            format!(
                "a recovery or re-issue since your identity journal was last read ({})",
                error.outcome()
            )
        })
    };
    Ok(SecurityAnswer::membership(answer).without(unknown))
}

async fn visibility(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
) -> Result<SecurityAnswer> {
    use rtk_sdk::HeldVisibility;
    let wider = runtime
        .endpoint()
        .published_visibility_differs(space)
        .await
        .map_err(domain)?
        .then(|| {
            "whether the broker still shows this space as it was: it has not been told of the change yet"
                .to_owned()
        });
    Ok(match runtime
        .endpoint()
        .space_visibility(space)
        .await
        .map_err(domain)?
    {
        HeldVisibility::Private => SecurityAnswer::visibility(ux::Visibility::Private),
        HeldVisibility::Listed(card) => SecurityAnswer::visibility(ux::Visibility::Listed {
            card: Box::new(public_card(*card)?),
        }),
        held => {
            let (handles, mut unknown) = live_handles(runtime, space).await;
            unknown.push("who holds a handle: whoever was given one can pass it on".to_owned());
            if held == HeldVisibility::ListingPending {
                unknown.push(
                    "the public card: this space is to be listed and none is published yet"
                        .to_owned(),
                );
            }
            SecurityAnswer::unlisted(handles).without(unknown)
        }
    }
    .without(wider))
}

fn public_card(card: rtk_proto::Card) -> Result<ux::PublicCard> {
    let availability = card.availability.as_ref();
    Ok(ux::PublicCard {
        capabilities: card.capabilities.iter().map(ToString::to_string).collect(),
        wake_tier: availability
            .and_then(|declared| declared.wake_tier)
            .map(|tier| kebab(&tier))
            .transpose()?,
        join_mode: card.join_mode.map(|mode| kebab(&mode)).transpose()?,
        bridges: card
            .egress
            .as_ref()
            .map(|egress| {
                egress
                    .bridges
                    .iter()
                    .map(|bridge| {
                        Ok(format!(
                            "{}, {}",
                            kebab(&bridge.platform)?,
                            kebab(&bridge.mode)?
                        ))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?,
        webhooks: card.egress.as_ref().map(|e| e.webhooks),
        notify_registrations: card.egress.as_ref().map(|e| e.notify_registrations),
        name: card.name,
        description: card.description,
        accepted_operations: card.accepted_operations,
        gateway: card.gateway,
        handle: card.handle,
        label: card.label,
        label_history: card.label_history,
        owner: card.owner,
        issued_at: card.issued_at,
    })
}

/// Who can find the caller: the broker holds its listing, so without the broker there is no
/// answer.
async fn own_visibility(runtime: &EndpointRuntime) -> Result<SecurityAnswer> {
    let listing = runtime.sequencer().await?.listing().await.map_err(domain)?;
    Ok(match (listing.visibility, listing.card) {
        (rtk_types::Discoverability::Listed, Some(card)) => {
            SecurityAnswer::visibility(ux::Visibility::Listed {
                card: Box::new(public_card(card)?),
            })
        }
        (rtk_types::Discoverability::Listed, None) => {
            return Err(Error::refused(Outcome::PolicyInputStale, "directory card"));
        }
        (rtk_types::Discoverability::Unlisted, _) => {
            SecurityAnswer::visibility(ux::Visibility::PrincipalUnlisted)
                .without(["who knows your handle: whoever was told it can pass it on".to_owned()])
        }
        (rtk_types::Discoverability::Private, _) => {
            SecurityAnswer::visibility(ux::Visibility::PrincipalPrivate)
        }
    })
}

/// The live L0 links of `space`, as the broker lists them.
async fn live_handles(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
) -> (
    Vec<(rtk_types::LinkId, rtk_types::PrincipalId)>,
    Vec<String>,
) {
    let mut handles = Vec::new();
    let read = async {
        let live = runtime
            .sequencer_for(space)
            .await?
            .link_inventory(space)
            .await
            .map_err(domain)?;
        handles.extend(live.into_iter().filter_map(|(id, link)| {
            (link.level == rtk_types::LinkLevel::L0).then_some((id, link.creator))
        }));
        Ok::<_, Error>(())
    }
    .await;
    let unknown = read
        .err()
        .map(|error| {
            format!(
                "every live handle: the broker's list could not be read ({})",
                error.outcome()
            )
        })
        .into_iter()
        .collect();
    (handles, unknown)
}

pub(super) fn kebab(value: &impl serde::Serialize) -> Result<String> {
    match serde_json::to_value(value) {
        Ok(Value::String(text)) => Ok(text),
        Ok(Value::Object(fields)) if fields.len() == 1 => {
            Ok(fields.keys().next().cloned().unwrap_or_default())
        }
        _ => Err(Error::malformed("enumeration name")),
    }
}

async fn link_panel(runtime: &EndpointRuntime, link: rtk_types::LinkId) -> Result<SecurityAnswer> {
    let current = async {
        let (observed, declaration) = diagnostics::observed_link(runtime, link).await?;
        let live = runtime
            .sequencer_for(declaration.space)
            .await?
            .link_inventory(declaration.space)
            .await
            .map_err(domain)?
            .contains_key(&link);
        Ok::<_, Error>((declaration, live, observed.redemptions, observed.fetches))
    }
    .await;
    let mut unknown = vec!["who holds the link: whoever was given it can pass it on".to_owned()];
    let (declaration, live, redemptions, fetches) = match current {
        Ok((declaration, live, uses, fetches)) => {
            (declaration, Some(live), Some(uses), Some(fetches))
        }
        Err(error)
            if matches!(
                error.outcome(),
                Outcome::TargetUnavailable | Outcome::TimedOut
            ) =>
        {
            let Some(declaration) = runtime
                .endpoint()
                .committed_link_declaration(link)
                .await
                .map_err(domain)?
            else {
                return Err(error);
            };
            rtk_env::note!(
                Warn,
                rtk_env::log::Step::Disclosure,
                "the sequencer did not answer, showing only the creator's committed link declaration",
                outcome = error.outcome()
            );
            unknown.push(format!(
                "whether the link still works and how often it was used or fetched. The sequencer did not answer ({}). Somebody may still be able to open it.",
                error.outcome()
            ));
            (declaration, None, None, None)
        }
        Err(error) => return Err(error),
    };
    // §13.5: a fragment is safe only where no page or redirect of an operator can read it.
    let native = match declaration.level {
        rtk_types::LinkLevel::L1 | rtk_types::LinkLevel::L2 => vec![
            "the native client (`rtk open`)".to_owned(),
            "`age` with the identity kept in a local file".to_owned(),
        ],
        rtk_types::LinkLevel::L0 | rtk_types::LinkLevel::L3 => Vec::new(),
    };
    Ok(SecurityAnswer::link(ux::LinkAnswer {
        link,
        level: declaration.level.to_string(),
        verb: kebab(&declaration.verb)?,
        retrieval_mode: kebab(&declaration.mode)?,
        expiry: declaration.expiry,
        live,
        uses_allowed: declaration.uses,
        redemptions,
        fetches,
        shortener_sees_clicks: declaration.shortener_disclosure(),
        readers: declaration.audience().into(),
        host_proof_paths: native,
    })
    .without(unknown))
}

async fn secret(
    context: &DispatchContext,
    handle: rtk_types::SecretHandleId,
) -> Result<SecurityAnswer> {
    let panel = match diagnostics::secret_panel(context, handle).await {
        Ok(panel) => panel,
        Err(error) if error.outcome() == Outcome::NotFound => {
            let runtime = context.endpoint()?;
            let endpoint = runtime.endpoint();
            let Some(given) = endpoint.secret_given(handle).await.map_err(domain)? else {
                return Err(error);
            };
            if !given.onward
                || given.gift.creator == runtime.principal()
                || given.recipients.contains(&runtime.device())
            {
                return Err(error);
            }
            // Reuse the source-side gates of secret.forward. A declaration alone
            // cannot establish that this device holds a forwardable envelope.
            let policy = endpoint
                .forward_policy(given.message)
                .await
                .map_err(domain)?;
            if policy.handle != handle
                || policy
                    .recipients
                    .iter()
                    .any(|r| r.principal == runtime.principal())
            {
                return Err(error);
            }
            rtk_env::note!(
                Debug,
                rtk_env::log::Step::Disclosure,
                "the source permits carrying a sealed envelope for another recipient, with no local use ledger"
            );
            return Ok(SecurityAnswer::carried_secret(handle, given.gift.expires));
        }
        Err(error) => return Err(error),
    };
    let statements = panel
        .handle
        .labels()
        .iter()
        .chain(&panel.residuals)
        .chain(&panel.advice)
        .cloned()
        .collect();
    let echoed = panel.echoed;
    rtk_env::note!(
        Debug,
        rtk_env::log::Step::Disclosure,
        "using the authorized custodian's adapter and enforcement facts for each use, whole history for echoes and one page for use details"
    );
    let answer = SecurityAnswer::secret(ux::SecretAnswer {
        handle,
        mode: kebab(&panel.mode)?,
        custodian_class: panel.custody,
        attested: panel.attested,
        uses: panel
            .handle
            .uses()
            .iter()
            .map(|entry| ux::SecretUseLine {
                name: entry.name.clone(),
                class: entry.class,
                enforcement: entry.enforcement,
            })
            .collect(),
        bits_spent: panel.spent_bits,
        bits_remaining: panel.remaining_bits,
        lifetime_cap: panel.cap,
        leak_ledger: data_encoding::BASE64.encode(
            &rtk_codec::to_vec(&panel.leak_ledger)
                .map_err(|_| Error::malformed("leak ledger statement"))?,
        ),
        statements,
        echoed,
        ledger_next: panel.ledger_next,
        use_ledger: panel
            .ledger
            .iter()
            .map(|entry| &entry.statement)
            .filter(|entry| matches!(entry.event, rtk_custodian::LedgerEvent::Use))
            .map(|entry| ux::SecretUseEntry {
                attempt: entry.attempt,
                at: entry.at,
                use_name: entry.use_name.clone(),
                destination: entry.destination.clone(),
                class: entry.use_class,
                outcome: entry.outcome.clone(),
                reveal_equivalent: entry.reveal_equivalent,
                echo_detected: entry.echo_detected,
            })
            .collect(),
        revoked: panel.revoked,
        evidence: panel.evidence,
    });
    Ok(if echoed {
        answer
    } else {
        answer.without([
            "whether a destination returned a function of the value the scrubber does not recognize"
                .to_owned(),
        ])
    })
}

/// The weakest place any controller key is held; `None` when some key's place is not attested.
fn weakest(
    keys: &[(
        rtk_proto::KeyMaterial,
        Option<rtk_types::ControllerSeparation>,
    )],
) -> Option<rtk_types::ControllerSeparation> {
    keys.iter()
        .map(|(_, separation)| *separation)
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .max()
}

async fn consent(runtime: &EndpointRuntime) -> Result<SecurityAnswer> {
    let endpoint = runtime.endpoint();
    let manifest = endpoint
        .consent_manifest(runtime.principal())
        .await
        .map_err(domain)?
        .map(|signed| signed.statement);
    let allowances = endpoint.standing_allowances().await.map_err(domain)?;
    let now = endpoint.now();
    let told = endpoint.rules_told_to_broker().await.map_err(domain)?;
    let mut opt_ins = Vec::new();
    let mut line = |index: Option<usize>, rule: &rtk_proto::ConsentRule| {
        use rtk_proto::{ConsentAction, ConsentDecision, ConsentScope, ConsentSubject};
        let allowance = allowances.iter().find(|held| Some(held.index) == index);
        let expired = rule.expiry().is_some_and(|expiry| expiry < now);
        let what = match rule.action() {
            ConsentAction::Contact => "first contact",
            ConsentAction::Admission => "adding me to a space or thread",
            ConsentAction::Wake => "waking me",
            ConsentAction::Mention => "mentioning me",
            ConsentAction::ReplyNotification => "telling me of replies",
            ConsentAction::Dispatch => "requests to me",
            ConsentAction::Secrets => "sending me secrets",
            ConsentAction::Derivatives => "copies made from my messages",
            ConsentAction::Observation => "read receipts and card details",
            ConsentAction::SpacePosture => "my staying in a space",
        };
        let bridge = rule.bridge().map(|target| match target {
            rtk_proto::BridgeTarget::Attachment(id) => format!("bridge attachment {id}"),
            rtk_proto::BridgeTarget::Platform { platform, operator } => {
                format!("{platform} bridges operated by {operator}")
            }
        });
        if let Some(bridge) = &bridge
            && allowance.is_some()
        {
            opt_ins.push(bridge.clone());
        }
        Ok(ux::ConsentLine {
            rule: u32::try_from(index.unwrap_or_default())
                .map_err(|_| Error::malformed("consent rule index"))?,
            who: match rule.subject() {
                ConsentSubject::Principal(principal) => principal.to_string(),
                ConsentSubject::Role { space, role } => {
                    format!("whoever holds the role {role} in {space}")
                }
                ConsentSubject::Org(org) => format!("everyone in {org}"),
                ConsentSubject::Anyone => "anyone".into(),
                ConsentSubject::ViaBridge => bridge
                    .as_ref()
                    .map_or("anyone through a bridge".into(), |bridge| {
                        format!("people through {bridge}")
                    }),
                ConsentSubject::Unknown => "parties nobody vouches for".into(),
                other => rtk_policy::format_consent_subject(other),
            },
            what: what.into(),
            decision: match rule.decision() {
                ConsentDecision::Allow => "allow",
                ConsentDecision::Ask => "ask",
                ConsentDecision::Deny => "deny",
            }
            .into(),
            scope: match rule.scope() {
                ConsentScope::Global => "everywhere".into(),
                ConsentScope::Space(space) => format!("in {space}"),
                ConsentScope::Thread(space, thread) => format!("in {thread} of {space}"),
            },
            expiry: rule.expiry(),
            expired,
            // A broker filter is the one way a rule leaves this endpoint for the host.
            disclosed_to_host: told.contains(rule),
            grows_with_membership: allowance.is_some_and(|held| held.grows_with_membership),
            older_than_30_days: allowance.and_then(|held| held.older_than_30_days),
        })
    };
    let held: &[_] = manifest.as_ref().map_or(&[], |manifest| &manifest.rules);
    let rules = held
        .iter()
        .enumerate()
        .map(|(index, rule)| line(Some(index), rule))
        .collect::<Result<Vec<_>>>()?;
    let told_before = told
        .iter()
        .filter(|rule| !held.contains(rule))
        .map(|rule| {
            Ok(ux::ConsentLine {
                // The sentence it stands in says so.
                disclosed_to_host: false,
                ..line(None, rule)?
            }
            .text())
        })
        .collect::<Result<Vec<_>>>()?;
    let separation = weakest(&endpoint.controller_separation().await.map_err(domain)?);
    let answer = SecurityAnswer::consent(ux::ConsentAnswer {
        manifest_version: manifest.map(|manifest| manifest.version),
        rules,
        told_before,
        bridge_opt_ins: opt_ins,
        controller_separation: separation,
    });
    let mut unknown = Vec::new();
    if separation.is_none() {
        unknown.push(
            "where every controller key is held: nobody attested it, so assume your agent can reach one"
                .to_owned(),
        );
    }
    Ok(answer.without(unknown))
}

async fn controller(runtime: &EndpointRuntime) -> Result<SecurityAnswer> {
    let endpoint = runtime.endpoint();
    let mut unknown = Vec::new();
    let read = match runtime.sequencer().await {
        Ok(client) => endpoint.sync_identity(&client).await.err().map(domain),
        Err(error) => Some(error),
    };
    if let Some(error) = read {
        unknown.push(format!(
            "changes other devices proposed since the identity journal was last read ({})",
            error.outcome()
        ));
    }
    let set = endpoint.controller_set().await.map_err(domain)?;
    let mut controllers = Vec::new();
    for (key, separation) in endpoint.controller_separation().await.map_err(domain)? {
        let id = data_encoding::HEXLOWER.encode(key.id().map_err(domain)?.as_bytes());
        if separation.is_none() {
            unknown.push(format!(
                "where controller key {id} is held: nobody attested it, so it is shown as CC-3"
            ));
        }
        controllers.push(ux::ControllerKeyLine {
            key: id,
            separation: separation.unwrap_or(rtk_types::ControllerSeparation::Cc3),
        });
    }
    let state = endpoint.identity_state().await.map_err(domain)?;
    let unread = endpoint.unread_consent().await.map_err(domain)?;
    if !unread.is_empty() {
        unknown.push(crate::consent::unread_notice(&unread));
    }
    let pending = state
        .pending()
        .filter_map(|record| match &record.state {
            rtk_identity::StatementState::Pending(change) => Some(ux::PendingControllerChange {
                proposal: rtk_sdk::proposal_id(&change.digest),
                objection_until: change.window_ends,
            }),
            _ => None,
        })
        .collect();
    Ok(SecurityAnswer::controller(ux::ControllerAnswer {
        controllers,
        change_threshold: set.change_threshold(),
        use_threshold: set.use_threshold(),
        pending,
    })
    .without(unknown))
}

async fn keys(context: &DispatchContext, runtime: &EndpointRuntime) -> Result<SecurityAnswer> {
    let endpoint = runtime.endpoint();
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let mut unknown = Vec::new();
    let mut lines = Vec::new();
    let native = |key: String, role, revoked| ux::KeyMaterialView {
        key,
        material: "Ed25519".into(),
        roles: vec![ux::KeyRoleView {
            role,
            binding_expiry: None,
        }],
        external_status: ux::ExternalKeyStatus::NotApplicable,
        forge_advisories: Vec::new(),
        external_status_warning: None,
        revoked,
        two_way_attested: None,
        attestations: Vec::new(),
    };
    let facts = endpoint
        .identity_facts(runtime.principal())
        .await
        .map_err(domain)?;
    for entry in &facts.chain {
        let certificate = &entry.certificate.statement;
        let mut line = native(
            hex(&certificate.device_key.to_bytes()),
            ux::KeyRole::Device,
            facts
                .removals
                .iter()
                .any(|removal| removal.removal.statement.device == certificate.device),
        );
        line.material = format!("Ed25519 (device {})", certificate.device);
        if facts
            .chain
            .first()
            .is_some_and(|first| first.certificate.statement.device == certificate.device)
            && let Some(kind) = facts.credential.statement.enrollment_passkey
        {
            line.material
                .push_str(&format!(" enrolled with a {}", kind.disclosure()));
        }
        lines.push(line);
    }
    if let Some(key) = &facts.recovery_key {
        lines.push(native(
            hex(&key.to_bytes()),
            ux::KeyRole::RecoverySigner,
            false,
        ));
    }
    let controllers: BTreeSet<rtk_proto::ControllerKeyId> = endpoint
        .controller_separation()
        .await
        .map_err(domain)?
        .iter()
        .map(|(key, _)| key.id())
        .collect::<std::result::Result<_, _>>()
        .map_err(domain)?;
    let (views, _) = key::views(context, runtime, runtime.principal(), None).await?;
    for view in views {
        let id: rtk_proto::ControllerKeyId = view.key.into();
        let material = view.material.decode().map_err(domain)?;
        let external = !matches!(material, rtk_proto::KeyMaterial::Ed25519(_));
        let mut roles = Vec::new();
        if controllers.contains(&id) {
            roles.push(ux::KeyRoleView {
                role: ux::KeyRole::Controller,
                binding_expiry: None,
            });
        }
        for binding in &view.bindings {
            let binding = binding.decode().map_err(domain)?;
            let role = match binding.role {
                rtk_proto::BindingRole::IdentityAttestation => continue,
                rtk_proto::BindingRole::Controller => ux::KeyRole::Controller,
                rtk_proto::BindingRole::RecoverySigner => ux::KeyRole::RecoverySigner,
                rtk_proto::BindingRole::MailEncryption => ux::KeyRole::MailEncryption,
                rtk_proto::BindingRole::MailSigning => ux::KeyRole::MailSigning,
            };
            roles.retain(|held| held.role != role || held.binding_expiry.is_some());
            roles.push(ux::KeyRoleView {
                role,
                binding_expiry: Some(binding.expiry),
            });
        }
        let key = view
            .fingerprint
            .clone()
            .unwrap_or_else(|| hex(id.as_bytes()));
        if external && !view.revoked && view.external_status_checked_at.is_none() {
            unknown.push(format!(
                "whether key {key} was revoked by its own issuer: no status was ever read"
            ));
        }
        lines.push(ux::KeyMaterialView {
            material: view.signer_disclosure.unwrap_or_else(|| {
                match material {
                    rtk_proto::KeyMaterial::Ed25519(_) => "Ed25519",
                    rtk_proto::KeyMaterial::CloudKms { .. }
                    | rtk_proto::KeyMaterial::ExternalEd25519(_) => "external Ed25519",
                    rtk_proto::KeyMaterial::Ssh(_) => "SSH",
                    rtk_proto::KeyMaterial::OpenPgp { .. } => "OpenPGP",
                    rtk_proto::KeyMaterial::Passkey { .. } => "passkey",
                    rtk_proto::KeyMaterial::X509 { .. } => "S/MIME",
                }
                .into()
            }),
            forge_advisories: view.forge_advisories,
            external_status_warning: view.external_status_warning,
            external_status: match view.external_status_checked_at {
                _ if !external => ux::ExternalKeyStatus::NotApplicable,
                Some(at) => ux::ExternalKeyStatus::CheckedAt(at),
                None => ux::ExternalKeyStatus::Missing,
            },
            revoked: view.revoked,
            // A binding is installed only after both directions verified (§4.11).
            two_way_attested: external.then_some(!view.attestations.is_empty()),
            attestations: view.attestations,
            roles,
            key,
        });
    }
    Ok(SecurityAnswer::keys(ux::KeyAnswer { keys: lines }).without(unknown))
}

/// §4.7: no capability token outlives this, so nothing issued before a revocation does.
const LONGEST_TOKEN: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);

async fn revocation(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    id: rtk_proto::RevocationId,
) -> Result<SecurityAnswer> {
    let (_, record) = diagnostics::committed_revocation(runtime, id).await?;
    let observed = revocation_observations(context, runtime, &record).await?;
    Ok(SecurityAnswer::revocation(observed.answer).without(observed.unknown))
}

pub(super) struct RevocationObservations {
    pub answer: ux::RevocationAnswer,
    pub unknown: Vec<String>,
    pub disclosures: Vec<rtk_proto::LedgerId>,
    pub suspect_range_actions: Vec<String>,
    pub suspect: Vec<rtk_explain::explain::SuspectAction>,
    pub epochs: Vec<rtk_api::dto::EpochExposure>,
    pub held: BTreeSet<rtk_types::SecretHandleId>,
    pub contained: BTreeSet<rtk_types::SecretHandleId>,
    pub deadlines: Vec<(rtk_types::SpaceId, rtk_types::Timestamp)>,
}

pub(super) async fn revocation_observations(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    record: &rtk_identity::RevocationRecord,
) -> Result<RevocationObservations> {
    use rtk_proto::RevocationTarget;
    let endpoint = runtime.endpoint();
    let mut disclosures = Vec::new();
    let effects = rtk_identity::revocation_effects(record).map_err(domain)?;
    let mut stopped: Vec<String> = [
        (effects.end_sessions, "its sessions"),
        (effects.fence_claims, "its claims"),
        (effects.revoke_custodian, "uses through its custodian"),
        (effects.end_links, "links it created"),
        (effects.remove_registrations, "registrations it created"),
        (effects.fence_secret_policies, "secret policies it created"),
    ]
    .into_iter()
    .filter(|(applies, _)| *applies)
    .map(|(_, what)| what.to_owned())
    .collect();
    let mut escaped = Vec::new();
    let mut rotate = BTreeSet::new();
    let mut suspect = Vec::new();
    let mut suspect_range_actions = Vec::new();
    let mut epochs = Vec::new();
    let mut held = BTreeSet::new();
    let mut contained = BTreeSet::new();
    let mut deadlines = Vec::new();
    let mut unknown = Vec::new();
    match &record.target {
        RevocationTarget::Secret { handle, .. }
        | RevocationTarget::SecretThrough { handle, .. } => {
            stopped.push(match &record.target {
                RevocationTarget::SecretThrough { through, .. } => format!(
                    "new uses of the secret's values up to generation {}, which its creator replaced, where this has been read",
                    through.0
                ),
                _ => "new uses of the secret where this revocation has been read".to_owned(),
            });
            match diagnostics::secret_panel(context, *handle).await {
                Ok(panel) => {
                    let used = panel.performed;
                    if used > 0 {
                        escaped.push(format!("{used} uses already performed with it here"));
                    }
                    if panel.policy.uses.iter().any(|entry| {
                        matches!(entry.form, rtk_secrets::policy::UseForm::Contained { .. })
                    }) {
                        contained.insert(*handle);
                    }
                    if panel.echoed || contained.contains(handle) || !panel.advice.is_empty() {
                        rotate.insert(*handle);
                    }
                    held.insert(*handle);
                }
                Err(error) => {
                    unknown.push(format!(
                        "whether the secret was echoed or allowed contained use ({})",
                        error.outcome()
                    ));
                    rotate.insert(*handle);
                }
            }
        }
        RevocationTarget::ExternalBinding { principal, key } => {
            stopped.push("statements the key signs that are sequenced after this".into());
            if *principal == runtime.principal() {
                suspect = endpoint.suspect_actions_of(*key).await.map_err(domain)?;
                suspect_range_actions =
                    crate::identity::suspect_range_actions(endpoint, record, key, &suspect).await?;
                escaped.extend(suspect_range_actions.iter().cloned());
            }
        }
        RevocationTarget::Device { .. } | RevocationTarget::Principal(_) => {
            let device = match &record.target {
                RevocationTarget::Device { device, .. } => Some(*device),
                _ => None,
            };
            // Principal journals are read only for this endpoint's principal.
            // Its full chain includes devices that a current roster omits.
            let me = runtime.principal();
            let devices: BTreeSet<_> = match device {
                Some(id) => [id].into(),
                None => endpoint
                    .identity_facts(me)
                    .await
                    .map_err(domain)?
                    .chain
                    .iter()
                    .map(|entry| entry.certificate.statement.device)
                    .collect(),
            };
            for space in endpoint.spaces().await.map_err(domain)? {
                let readable = endpoint
                    .readable_epochs(space, device)
                    .await
                    .map_err(domain)?;
                if !readable.is_empty() {
                    escaped.push(format!("space {space}, readable epochs {readable:?}"));
                    epochs.push(rtk_api::dto::EpochExposure {
                        space,
                        epochs: readable,
                    });
                }
                match endpoint
                    .grant_expiries_at(space, device, record.sequenced_at)
                    .await
                {
                    Ok(times) => deadlines.extend(times.into_iter().map(|time| (space, time))),
                    Err(error) => {
                        unknown.push(format!("grant expiries in {space} ({})", error.outcome()))
                    }
                }
                let mut after = None;
                loop {
                    let page = endpoint
                        .disclosures(space, after, 128)
                        .await
                        .map_err(domain)?;
                    let Some(last) = page.last() else { break };
                    after = Some(last.intent.statement.ledger_id);
                    disclosures.extend(
                        page.iter()
                            .filter(|entry| {
                                devices.contains(&entry.intent.statement.actor)
                                    && entry.outcome.as_ref().is_none_or(|outcome| {
                                        outcome.statement.status
                                            != rtk_proto::OutcomeStatus::FailedDefinite
                                    })
                            })
                            .map(|entry| entry.intent.statement.ledger_id),
                    );
                }
            }
            held.extend(
                endpoint
                    .confirmed_deliveries(me, device)
                    .await
                    .map_err(domain)?,
            );
            // A different device of the same principal can have a different
            // custodian. Never attribute this machine's inventory to that device.
            if device.is_none_or(|id| id == runtime.device())
                && let Some(peer) = &context.custodian
            {
                match peer
                    .gate(rtk_custodian::protocol::GateCall::Inventory {
                        principal: me,
                        space: None,
                    })
                    .await
                {
                    Ok(rtk_custodian::protocol::GateAnswer::Inventory(handles)) => {
                        for (handle, _) in handles {
                            held.insert(handle.id());
                            if handle.uses().iter().any(|entry| {
                                entry.class
                                    == rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4)
                            }) {
                                contained.insert(handle.id());
                            }
                        }
                    }
                    _ => unknown.push("local custodian inventory".into()),
                }
            }
            // A policy can establish possible contained use on another device.
            // Naming it as a recipient alone does not establish delivery.
            for id in crate::secret_state::created(&context.state_dir) {
                let Ok(policy) =
                    id.and_then(|id| crate::secret_state::load(&context.state_dir, id))
                else {
                    unknown.push("an unreadable local secret policy".into());
                    continue;
                };
                if policy.policy.creator == me
                    && policy.activation.is_some()
                    && policy
                        .policy
                        .recipients
                        .iter()
                        .any(|r| r.principal == me && (device.is_none() || r.device == device))
                    && policy.policy.uses.iter().any(|entry| {
                        matches!(entry.form, rtk_secrets::policy::UseForm::Contained { .. })
                    })
                {
                    contained.insert(policy.policy.handle);
                }
            }
            rotate.extend(&contained);
            for id in &disclosures {
                escaped.push(format!("disclosure {id:?} out of the group"));
            }
            escaped.push("everything it already received".into());
            unknown.extend([
                "individual token expiries outside the retained grants".into(),
                "readable epochs outside this endpoint's observed membership".into(),
                "remote custodian holdings and contained uses outside known policies".into(),
                "remote disclosures missing from the local ledger".into(),
            ]);
        }
    }
    escaped.extend(held.iter().map(|id| format!("custodian held {id}")));
    escaped.extend(contained.iter().map(|id| format!("contained use of {id}")));
    let stops_at = effects
        .invalidate_tokens
        .then(|| record.sequenced_at.saturating_add(LONGEST_TOKEN));
    Ok(RevocationObservations {
        answer: ux::RevocationAnswer {
            stopped_now: stopped,
            stops_at,
            already_escaped: escaped,
            rotate_at_source: rotate.into_iter().collect(),
        },
        disclosures,
        suspect,
        suspect_range_actions,
        epochs,
        held,
        contained,
        deadlines,
        unknown,
    })
}

async fn recovery_loss(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
) -> Result<SecurityAnswer> {
    let mut answer = runtime.endpoint().recovery_loss().await.map_err(domain)?;
    let mut unknown =
        vec!["whether a backup, an archive or another member still holds any of this".to_owned()];
    let held = match &context.custodian {
        Some(custodian) => {
            match custodian
                .gate(rtk_custodian::protocol::GateCall::Inventory {
                    principal: runtime.principal(),
                    space: None,
                })
                .await
            {
                Ok(rtk_custodian::protocol::GateAnswer::Inventory(handles)) => Some(handles.len()),
                _ => None,
            }
        }
        None => None,
    };
    match held {
        Some(0) => {}
        Some(count) => answer.lost.push(format!(
            "{count} secret{} this machine's custodian holds, unless you made a custody backup and still have the key it was sealed to: the recovery code does not open it.",
            if count == 1 { "" } else { "s" }
        )),
        None => unknown.push("how many secrets are in custody: no custodian answered".into()),
    }
    Ok(SecurityAnswer::loss(answer).without(unknown))
}

async fn guarantees(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    selected: Option<String>,
    evidence: Option<&rtk_labels::VerifiedManifest>,
) -> Result<SecurityAnswer> {
    use rtk_labels::guarantees::{catalog, lookup};
    let facts = endpoint.checked_conditions(space).await.map_err(domain)?;

    let entries = match &selected {
        Some(id) if id == "burn-and-expiry" => catalog()
            .filter(|entry| rtk_labels::guarantees::BURN_GUARANTEES.contains(&entry.id))
            .collect(),
        Some(id) => vec![lookup(id).ok_or_else(|| Error::refused(Outcome::NotFound, "guarantee"))?],
        None => catalog().collect(),
    };
    let mut views = Vec::new();
    let withdrawn = endpoint.withdrawals().await.map_err(domain)?;
    for entry in entries {
        let id = entry.id;
        let mut view = facts.view(id, evidence).map_err(domain)?;
        if let Some(statement) = withdrawn.iter().find(|w| {
            entry
                .capabilities
                .contains(&w.statement.capability.as_str())
        }) {
            let outcome = Outcome::CapabilityWithdrawn {
                id: statement.statement.capability.clone(),
            };
            view.assurance = None;
            view.evidence_label = "unavailable".into();
            view.unavailable = Some(rtk_labels::guarantees::UnavailableReason {
                reason: outcome.to_string(),
                outcome: Some(outcome),
            });
        }
        views.push(view);
    }
    rtk_env::note!(
        Debug,
        rtk_env::log::Step::Disclosure,
        "reporting the scope and limits of each guarantee separately from its current status after evidence and withdrawal checks",
        space,
        guarantees = views.len()
    );
    Ok(SecurityAnswer::guarantee(
        &views,
        &views
            .iter()
            .flat_map(|v| v.record.conditions.iter())
            .filter(|c| c.holds.is_some())
            .map(|c| c.name.clone())
            .collect(),
    ))
}
