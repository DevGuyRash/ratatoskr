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
        _: rtk_delivery::CallPermit,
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
) -> Result<(), Error> {
    let store = BridgeStore::new(rtk_store::EndpointStore::in_memory()?, pool.clone());
    let id = RegistrationId::from_bytes([11; 16]);
    let mut milestones = Milestones::default();
    for stage in [Stage::NotifyEgress, Stage::IngestMirror] {
        for platform in [Platform::Email, Platform::Slack] {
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
    let locator = Locator::parse("ratatoskr:loc/key.sealed".into())?;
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
        },
        rtk_delivery::BridgeAuthorization {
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
        },
        &Default::default(),
        now,
    )?;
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
    store
        .remember_post(
            Platform::Slack,
            "team".into(),
            "post1".into(),
            id,
            message(),
            now,
        )
        .await?;
    let deletion = Delivery::burn_delete(&mirror, message(), now).await?;
    results.entry("H-EFF-6").or_default().push(check("burn requests deletion of the original mirror post and labels delivery advisory",
        matches!(decode(&deletion)?, Request::Delete{target,post} if target=="channel" && post=="post1")
        && Delivery::deletion_notice(Platform::Slack,now).contains("deletion requested, not guaranteed")));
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
        .challenge(incoming.account.clone(), p(1), now, rng)
        .await?;
    ids.confirm_link(
        link.id,
        code.as_str(),
        Some(&sign(&link, CeremonyChannel::SeparateDevice)?),
        &enrolled,
        now,
    )
    .await?;
    let linked = ids
        .linked(&incoming.account)
        .await?
        .ok_or(Error::Malformed)?;
    let operation = incoming.operation.ok_or(Error::Malformed)?;
    let proposal = ids
        .propose_operation(Some(linked.principal), operation.clone(), now, rng)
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
    Ok(())
}
