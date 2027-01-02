//! §§11.5, 17.6 and 21.2. Exercise a mirror with an isolated provider and no live platform.
use super::*;
use rtk_bridges::{
    Platform,
    identity::{self, EnrolledDevice, Identities},
    ingest::{Ingest, Trust, Verifier},
    notice::{Event, LocalAliases, Locator, Notice},
    outbound::{Content, Delivery, MessageOrigin, MirrorInput, SECRET_PLACEHOLDER},
    platform::{Milestone, Milestones, Stage},
    registration::{Config, Mode, Registration, RegistrationChecks},
    store::BridgeStore,
};
use rtk_custodian::adapter::platform::Request;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision};
use rtk_types::{RegistrationId, SecretHandleId};
use std::sync::Arc;
use zeroize::Zeroizing;
struct ProviderMac;
impl rtk_webhooks::signing::MacAdapter for ProviderMac {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> rtk_webhooks::Result<[u8; 32]> {
        Err(rtk_webhooks::Error::new(
            Outcome::CapabilityAbsent,
            "verification only",
        ))
    }
    async fn verify(
        &self,
        _: SecretHandleId,
        input: rtk_webhooks::signing::MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        Ok(rtk_crypto::verify_hmac_sha256(&[9; 32], &input.signed_bytes()?, tag).is_ok())
    }
}
fn slack_headers(body: &[u8], now: Timestamp) -> Result<http::HeaderMap, Error> {
    let ts = (now.as_millis() / 1000).to_string();
    let bytes = [format!("v0:{ts}:").as_bytes(), body].concat();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-slack-request-timestamp",
        ts.parse().map_err(|_| Error::Malformed)?,
    );
    headers.insert(
        "x-slack-signature",
        format!(
            "v0={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &bytes))
        )
        .parse()
        .map_err(|_| Error::Malformed)?,
    );
    Ok(headers)
}

pub(super) async fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    endpoint: &rtk_sdk::Endpoint,
    key: &SigningKey,
    now: Timestamp,
    pool: Arc<rtk_crypto::ComputePool>,
    source: super::retention::NoticeSource,
) -> Result<(), Error> {
    use rtk_bridges::trace::{CROSSING, GATE};
    let decisions = Arc::new(rtk_env::MemorySink::new());
    let store = BridgeStore::new(rtk_store::EndpointStore::in_memory()?, pool.clone())
        .with_trace(decisions.clone());
    let replay = |expected: &[&str]| -> Result<(), Error> {
        let mut records = decisions.take();
        crate::trace::check_runtime_trace(&records, expected)?;
        for (index, record) in records.iter_mut().enumerate() {
            if record.input.windows(11).any(|w| w == b"late author") {
                return Err(Error::Malformed);
            }
            record.decision.push(0);
            if !matches!(
                crate::trace::check_runtime_trace(
                    std::slice::from_ref(record),
                    &expected[index..=index]
                ),
                Err(Error::Trace {
                    kind: crate::TraceFailure::Decision,
                    ..
                })
            ) {
                return Err(Error::Malformed);
            }
        }
        Ok(())
    };
    let id = RegistrationId::from_bytes([11; 16]);
    let mut milestones = Milestones::default();
    // Ingest/mirror milestones wait for the first wave's whole notify stream (PRD §25 E3).
    let streams: [(Stage, &[Platform]); 2] = [
        (Stage::NotifyEgress, &Platform::FIRST_WAVE),
        (Stage::IngestMirror, &[Platform::Email, Platform::Slack]),
    ];
    for (stage, platforms) in streams {
        for &platform in platforms {
            milestones.record(Milestone {
                platform,
                stage,
                test_record: "simulated provider for standing rehearsal".into(),
                at: now,
            })?;
        }
    }
    let expires = now.saturating_add(DurationMs::from_hours(1));
    let device = endpoint.device();
    let config = Config {
        id,
        generation: Generation(1),
        space: space(),
        registrant: p(1),
        device,
        platform: Platform::Slack,
        mode: Mode::Mirror,
        credential: Some(SecretHandleId::from_bytes([7; 16])),
        destination_name: "Local mirror".into(),
        namespace: "team".into(),
        target: "channel".into(),
        placement: rtk_labels::inventory::Placement::EndpointLocal,
        expires,
    };
    let checks = || RegistrationChecks {
        caller: p(1),
        authority: Ok(()),
        space_policy: Ok(()),
        approval: Ok(()),
        approved_text: Some(config.approval_text()),
        locked: false,
        private_repository: true,
    };
    let absent = Registration::create(
        config.clone(),
        checks(),
        &Milestones::default(),
        store.clone(),
        &super::origin::Inventory::default(),
        now,
    )
    .await;
    results.entry("H-LNK-7").or_default().push(check(
        "unqualified platform cannot accept mirror traffic",
        refused(absent, Outcome::CapabilityAbsent),
    ));
    let mirror = Registration::create(
        config.clone(),
        checks(),
        &milestones,
        store.clone(),
        &super::origin::Inventory::default(),
        now,
    )
    .await?;
    replay(&[GATE, GATE])?;
    let observations = Arc::new(rtk_env::MemorySink::new());
    let observed = mirror.clone().with_trace(observations.clone());
    let before = observed.is_live(now).await;
    let at_expiry = observed.is_live(expires).await;
    let mut records = observations.take();
    let expected = ["runtime.bridge.live"; 2];
    crate::trace::check_runtime_trace(&records, &expected)?;
    records[1].decision = records[0].decision.clone();
    results.entry("H-LNK-7").or_default().push(check(
        "mirror admission expires at the deadline and replay rejects a stale permit",
        before
            && !at_expiry
            && matches!(
                crate::trace::check_runtime_trace(&records, &expected),
                Err(Error::Trace {
                    index: 1,
                    kind: crate::TraceFailure::Decision
                })
            ),
    ));
    let locator = Locator::parse(rtk_links::locator::native(&rtk_proto::Locator {
        key_id: rtk_proto::LocatorKeyId([1; 16]),
        sealed: vec![2; 48],
    }))?;
    let gates = rtk_delivery::BridgeAuthorization {
        attachment: Ok(()),
        approval: Ok(()),
        operator_declared: true,
        direct_space: false,
        secret: false,
        per_principal_burn: false,
        consent: Ok(()),
        burn: Ok(()),
        authority: Ok(()),
        network: Ok(()),
        relay_header_protection: true,
    };
    let placeholder = Delivery::mirror(
        &mirror,
        MirrorInput {
            message: message(),
            author: p(1),
            policy: Default::default(),
            per_principal_burn: false,
            origin: MessageOrigin::Native,
            content: Content::Secret,
            locator: locator.clone(),
            thread: rtk_types::ThreadId::from_bytes([7; 16]),
        },
        gates.clone(),
        &Default::default(),
        now,
        rtk_types::defaults::CONSENT_FRESHNESS,
    )?;
    replay(&[GATE, CROSSING])?;
    let decode = |delivery: &Delivery| {
        Request::decode(&delivery.bound_request(&mirror, "team")?.body)
            .map_err(|_| Error::Malformed)
    };
    let mut aliases = LocalAliases::default();
    aliases.set_space(space(), "Local inbox".into())?;
    let notice = Notice::build(
        &aliases,
        space(),
        Event::NewMessage,
        1,
        locator.clone(),
        Some(p(1)),
        Default::default(),
    )?;
    let json: serde_json::Value =
        serde_json::from_slice(&notice.bytes()?).map_err(|_| Error::Malformed)?;
    results.entry("H-SEC-11").or_default().extend([
        check("bridge emits exactly the sealed placeholder and locator",matches!(decode(&placeholder)?, Request::Post{text,files,..} if text==format!("{SECRET_PLACEHOLDER} {}",locator.as_str()) && files.is_empty())),
        check("notify emits only local alias, event, count and locator",json==serde_json::json!({"event":"new-message","space_alias":"Local inbox","count":"1","locator":locator.as_str()})),
    ]);
    let notified = direct_notice(
        results.entry("H-REST-1").or_default(),
        source,
        locator.clone(),
        config.clone(),
        store.clone(),
        &milestones,
        now,
    )
    .await?;
    results
        .entry("H-LNK-9")
        .or_default()
        .push(check(crate::coverage::DIRECT_NOTIFY, notified));
    replay(&[
        GATE,
        GATE,
        GATE,
        "runtime.bridge.live",
        "runtime.bridge.live",
        GATE,
    ])?;
    store
        .remember_post(
            Platform::Slack,
            "team".into(),
            "post1".into(),
            0,
            id,
            message(),
            now,
        )
        .await?;
    let deletion = Delivery::burn_delete(&mirror, message(), now).await?;
    results.entry("H-EFF-6").or_default().push(check("burn requests deletion of the original mirror post and labels delivery advisory",
        matches!(decode(&deletion)?, Request::Delete{target,post} if target=="channel" && post=="post1")
        && Delivery::deletion_notice(Platform::Slack,now,rtk_bridges::outbound::CopyState::Requested,rtk_bridges::outbound::CopyFiles::None).contains("deletion requested, not guaranteed")));
    let verifier = Verifier::Slack {
        signing_secret: SecretHandleId::from_bytes([8; 16]),
    };
    let verify = async |body: &[u8], headers: &http::HeaderMap, time| {
        verifier
            .verify(
                "slack/team",
                headers,
                Zeroizing::new(body.to_vec()),
                time,
                &ProviderMac,
                &pool,
            )
            .await
    };
    let slash = b"team_id=team&user_id=human&channel_id=channel&command=%2Fsend&text=hello";
    let headers = slack_headers(slash, now)?;
    let incoming = verify(slash, &headers, now).await?.message()?;
    let ids = Identities::new(store.clone());
    let enrolled = EnrolledDevice {
        principal: p(1),
        device,
        key: key.verifying_key(),
        valid_until: expires,
    };
    let sign = |proposal: &rtk_proto::Proposal, channel| -> Result<_, Error> {
        Ok(Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rtk_proto::rendered_digest(proposal, &identity::render(proposal)?)?,
                channel,
                device,
                confirmed_at: now,
            },
            key,
        )?)
    };
    let (link, code) = ids
        .challenge(incoming.account.clone(), Default::default(), p(1), now, rng)
        .await?;
    ids.confirm_link(
        link.id,
        code.as_str(),
        Some(&sign(&link, CeremonyChannel::SeparateDevice)?),
        &enrolled,
        now,
    )
    .await?;
    replay(&[GATE; 4])?;
    let linked = ids
        .linked(&incoming.account)
        .await?
        .ok_or(Error::Malformed)?;
    // H-RPL-6. An unlinked sender tries a real linked account and an
    // unknown token. The link alone grants no visibility to this sender.
    let probe = br#"{"team_id":"team","event_id":"probe","event":{"user":"visitor","channel":"channel","ts":"post5","text":"<@human> <@unknown>"}}"#;
    let assertion = verify(probe, &slack_headers(probe, now)?, now)
        .await?
        .message()?;
    let candidates = ids
        .slack_mentions(&assertion.account.workspace, &assertion.text)
        .await?;
    let resolve = |member, appeared| {
        let named = candidates
            .iter()
            .any(|m| m.target == rtk_proto::MentionTarget::Principal(linked.principal));
        rtk_wake::resolve_scoped_mention(
            named && member,
            &[rtk_types::ThreadId::from_bytes([7; 16])].into(),
            |_| Ok::<_, Error>(appeared),
        )
    };
    let hidden = resolve(true, false)?;
    results.entry("H-RPL-6").or_default().push(check(
        "a bridge-asserted identity probing a linked account sees only members who appeared in scope",
        assertion.trust == Trust::BridgeAsserted && ids.linked(&assertion.account).await?.is_none()
            && candidates.len() == 1 && resolve(true, true)? == rtk_wake::MentionResult::Valid
            && hidden == resolve(false, true)?
            && hidden.outcome() == Some(Outcome::MentionUnresolved)
    ));
    // NG-15. A linked account's opt-in cannot authorize a later author.
    let later = now.saturating_add(DurationMs::from_secs(1));
    let late = p(2);
    let mut projections = rtk_policy::ProjectionStore::default();
    let project = |principal, published_at| rtk_policy::ConsentProjection {
        principal,
        space: space(),
        cg: 1,
        value: rtk_proto::DerivativeValue::Allow,
        bridge_attachments: [id].into(),
        published_at,
        bridge_threads: Default::default(),
    };
    projections.accept(project(linked.principal, linked.linked_at))?;
    let target = MessageRef {
        seq: Seq(2),
        header_digest: HeaderDigest::from_bytes([2; 32]),
        ..message()
    };
    let render = |author, projections: &rtk_policy::ProjectionStore, burn| -> Result<_, Error> {
        let mut checks = gates.clone();
        checks.burn = burn;
        let policy = rtk_proto::DerivativePolicy {
            cross_post: rtk_proto::DerivativeValue::Allow,
            bridge_platforms: ["slack".to_owned()].into(),
            ..Default::default()
        };
        // Replay the export gate and route from the fixture inputs. The driver's
        // projection, locator and rendered text stay local; only agreement is reported.
        let mut model = checks.clone();
        model.consent = match rtk_policy::evaluate_derivative_export_kind(
            later,
            author,
            target.space,
            &policy,
            projections,
            rtk_policy::DerivativeKind::Bridge {
                platform: "slack".into(),
                thread: None,
            },
            Some(id),
            rtk_types::defaults::CONSENT_FRESHNESS,
        ) {
            Ok(rtk_policy::DerivativeExportDecision::Allowed) => Ok(()),
            Ok(_) => Err(Outcome::PolicyDenied),
            Err(error) => Err(error.outcome()),
        };
        let expected = rtk_delivery::bridge_route(&model, false);
        let delivery = Delivery::mirror(
            &mirror,
            MirrorInput {
                message: target,
                author,
                policy,
                per_principal_burn: false,
                origin: MessageOrigin::Native,
                content: Content::Text {
                    text: "late author".into(),
                    files: Vec::new(),
                },
                locator: locator.clone(),
                thread: rtk_types::ThreadId::from_bytes([7; 16]),
            },
            checks,
            projections,
            later,
            rtk_types::defaults::CONSENT_FRESHNESS,
        )?;
        let Request::Post { text, files, .. } = decode(&delivery)? else {
            return Err(Error::Malformed);
        };
        let route_matches = match expected {
            rtk_delivery::BridgeRoute::Content => {
                delivery.carries_content() && text == "late author"
            }
            rtk_delivery::BridgeRoute::Placeholder(_) => {
                !delivery.carries_content()
                    && text.starts_with(rtk_bridges::outbound::WITHHELD_PLACEHOLDER)
            }
            rtk_delivery::BridgeRoute::NotBridged(_) => false,
        };
        Ok((text, files.is_empty(), route_matches))
    };
    let before = render(late, &projections, Ok(()))?;
    projections.accept(project(late, later))?;
    let allowed = render(late, &projections, Ok(()))?;
    store
        .remember_post(
            Platform::Slack,
            "team".into(),
            "late-post".into(),
            0,
            id,
            target,
            later,
        )
        .await?;
    let delete = Delivery::burn_delete(&mirror, target, later).await?;
    let retry = render(late, &projections, Err(Outcome::PolicyDenied))?;
    replay(&[GATE, CROSSING, GATE, CROSSING, GATE, CROSSING])?;
    let withheld = format!(
        "{} {}",
        rtk_bridges::outbound::WITHHELD_PLACEHOLDER,
        locator.as_str()
    );
    results.entry("H-RPL-15").or_default().push(check(crate::coverage::BRIDGE_BURN,
        linked.principal != late && before == (withheld.clone(), true, true)
        && allowed == ("late author".into(), true, true)
        && matches!(decode(&delete)?, Request::Delete {target, post} if target=="channel" && post=="late-post")
        && retry == (withheld, true, true)));
    let operation = incoming.operation.ok_or(Error::Malformed)?;
    let proposal = ids
        .propose_operation(
            Some(linked.principal),
            operation.clone(),
            identity::TypedBy::Linked(linked.account.clone()),
            now,
            rng,
        )
        .await?;
    let check_op = async |proof: Option<&Signed<CeremonyConfirmation>>| {
        ids.confirm_operation(proposal.id, proof, &enrolled, now)
            .await
    };
    let checks = results.entry("H-LNK-7").or_default();
    checks.push(check(
        "linked account and slash command cannot substitute for a device ceremony",
        incoming.trust == Trust::BridgeAsserted
            && operation.name == "send"
            && refused(identity::approve_on_platform(), Outcome::CeremonyRequired)
            && refused(check_op(None).await, Outcome::CeremonyRequired)
            && refused(
                check_op(Some(&sign(&proposal, CeremonyChannel::SharedShell)?)).await,
                Outcome::SeparationRequired,
            )
            && check_op(Some(&sign(&proposal, CeremonyChannel::SeparateDevice)?))
                .await?
                .operation()
                == &operation
            && refused(
                check_op(Some(&sign(&proposal, CeremonyChannel::SeparateDevice)?)).await,
                Outcome::PolicyDenied,
            ),
    ));
    checks.push(check(
        "signature mismatch and expired provider event are refused",
        refused(
            verify(b"other", &headers, now).await,
            Outcome::SignatureInvalid,
        ) && refused(
            verify(slash, &headers, expires).await,
            Outcome::SignatureInvalid,
        ),
    ));
    replay(&[GATE; 9])?;
    let ingest = Ingest {
        store,
        identities: ids,
        registration: id,
        signer: Arc::new(SigningKey::generate(rng, KeyClass::Device)),
    };
    let event = |post: &str| {
        serde_json::json!({"event_id":if post=="post1" {"own"}else{"same"},"team_id":"team","event":{"channel":"channel","user":"human","ts":post,"text":"prose"}}).to_string()
    };
    let accept = async |post: &str| -> Result<_, Error> {
        let text = event(post);
        let bytes = text.as_bytes();
        let msg = verify(bytes, &slack_headers(bytes, now)?, now).await?;
        Ok(ingest.accept(endpoint, msg, "team", now).await)
    };
    let bot = br#"{"team_id":"team","event_id":"bot","event":{"user":"human","channel":"channel","ts":"post4","text":"prose","bot_id":"bot"}}"#;
    checks.push(check(
        "own post ID and bot origin independently suppress loopback",
        refused(accept("post1").await?, Outcome::PolicyDenied)
            && refused(
                verify(bot, &slack_headers(bot, now)?, now).await,
                Outcome::PolicyDenied,
            ),
    ));
    let first = accept("post2").await?;
    checks.push(check(
        "a duplicate provider event ID cannot be rebound to different content",
        refused(first, Outcome::NotFound)
            && refused(accept("post3").await?, Outcome::TargetMismatch),
    ));
    let live = "runtime.bridge.live";
    replay(&[live, GATE, live, GATE, live, live, GATE])?;
    let restore = results.entry("H-REST-1").or_default();
    let removal = super::recovery::removal(
        restore,
        now,
        config.space,
        id,
        rtk_proto::RegistrationKind::Bridge,
    )
    .await?;
    let attached = mirror.is_live(now).await;
    mirror.apply_authority(&removal).await?;
    restore.push(check(
        "bridge detachment stops admission after rollback",
        attached && !mirror.is_live(now).await,
    ));
    Ok(())
}

async fn direct_notice(
    restore: &mut Checks,
    source: super::retention::NoticeSource,
    locator: Locator,
    config: Config,
    store: BridgeStore,
    milestones: &Milestones,
    now: Timestamp,
) -> Result<bool, Error> {
    // §23.3 NG-16. A locked pair can publish an endpoint notice without
    // adding the platform as a member. The same burn feed gates both attempts.
    let group = &source.group;
    let members: BTreeSet<_> = group
        .members
        .iter()
        .map(|c| (c.principal, c.device))
        .collect();
    if !group.active
        || group.space != source.target.source.space
        || group.space != source.before.space()
        || group.space != source.after.space()
        || members != BTreeSet::from([(p(1), d(1)), (p(2), d(2))])
    {
        return Ok(false);
    }
    let direct = rtk_sdk::SpaceKind::Direct { peer: p(2) };
    direct.verify_membership(p(1), &group.policy)?;
    let locked = matches!(group.policy.membership, rtk_mls::MembershipLock::Pair(..));
    let mut aliases = LocalAliases::default();
    aliases.set_space(group.space, "Private pair".into())?;
    // One new message and one registered member, independent of roster size (§17.6).
    let notice = Notice::build(
        &aliases,
        group.space,
        Event::NewMessage,
        1,
        locator,
        Some(p(1)),
        Default::default(),
    )?;
    let direct_config = Config {
        id: RegistrationId::from_bytes([12; 16]),
        registrant: p(2),
        device: d(2),
        space: group.space,
        destination_name: "Direct notices".into(),
        ..config
    };
    let pair_checks = |config: &Config| RegistrationChecks {
        locked,
        caller: p(2),
        approved_text: Some(config.approval_text()),
        authority: Ok(()),
        space_policy: Ok(()),
        approval: Ok(()),
        private_repository: true,
    };
    let declarations = super::origin::Inventory::default();
    let denied = Registration::create(
        direct_config.clone(),
        pair_checks(&direct_config),
        milestones,
        store.clone(),
        &declarations,
        now,
    )
    .await;
    let direct_config = Config {
        mode: Mode::Notify {
            opt_ins: Default::default(),
            cadence: rtk_bridges::registration::Cadence::Immediate,
            choice: rtk_bridges::registration::DigestChoice::EveryMessage,
        },
        ..direct_config
    };
    let reg = Registration::create(
        direct_config.clone(),
        pair_checks(&direct_config),
        milestones,
        store.clone(),
        &declarations,
        now,
    )
    .await?;
    let copy = rtk_retention::copy::RecipientCopy::new(source.target.source, p(2), now);
    let send = |feed, time| -> Result<_, Error> {
        use rtk_retention::derivatives::{ExternalBurnDecision, external_delivery};
        let decision = external_delivery(
            feed,
            rtk_retention::feed::GatedAction::Notify,
            &source.target,
            &copy,
            None,
            time,
            rtk_types::defaults::BURN_SYNC_MAX_STALENESS,
        )?;
        let burn = match decision {
            ExternalBurnDecision::Eligible => Ok(()),
            ExternalBurnDecision::CancelBeforeFirstByte => Err(Outcome::BurnedBeforeDelivery),
            _ => return Ok(None),
        };
        Ok(Some(Delivery::notice(
            &reg,
            notice.clone(),
            source.target.source,
            &rtk_delivery::NotifyAuthorization {
                registration: Ok(()),
                space_policy: Ok(()),
                event_opted_in: true,
                burn,
            },
            time,
        )))
    };
    let Some(Ok(delivery)) = send(&source.before, now)? else {
        return Ok(false);
    };
    let allowed = delivery.bound_request(&reg, "team")?;
    let sent = Request::decode(&allowed.body).map_err(|_| Error::Malformed)?;
    let declared = declarations.bridge_declaration()?;
    let live = reg.is_live(now).await;
    let removal = super::recovery::removal(
        restore,
        now,
        group.space,
        direct_config.id,
        rtk_proto::RegistrationKind::Notify,
    )
    .await?;
    reg.apply_authority(&removal).await?;
    restore.push(check(
        "notify removal stops admission after rollback",
        live && !reg.is_live(now).await,
    ));
    Ok(locked
        && refused(denied, Outcome::PolicyDenied)
        && declared.space == source.target.source.space
        && declared.registrant == p(2)
        && declared.device == d(2)
        && declared.approval_text
            == "Activity of this space is reported to Slack for 1 member (notify)."
        && matches!(declared.destination.kind,rtk_labels::inventory::DestinationKind::Notify { platform, event_types } if platform=="slack" && event_types.contains("new-message"))
        && matches!(sent,Request::Notify{notice: bytes,..} if bytes == notice.bytes()?)
        && send(&source.after, source.burned_at)?
            .is_some_and(|outcome| refused(outcome, Outcome::BurnedBeforeDelivery)))
}
