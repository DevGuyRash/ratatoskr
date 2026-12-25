//! Webhook destination checks, queued key rotation and durable ingest replay (PRD §17.3, §21.2).
use super::*;
use rtk_crypto::ComputePool;
use rtk_net::{
    Network, NetworkPolicy,
    tls::{ClientTls, TrustRoots},
};
use rtk_proto::{BrokerId, CapabilityRef, LedgerId};
use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease, SqlitePrimaryStore};
use rtk_types::RegistrationId;
use rtk_webhooks::{
    Ed25519SigningKey, SignedWebhookHeaders, SigningMode, TrustedKey, WebhookSigner,
    event::{Content, Egress, EventId, FrozenEvent},
    ingest::{IngestConfig, IngestRegistration, Placement, SenderProfile, VerifiedProfile},
    registration::{Config, EffectScope, Kind, Registration, RegistrationChecks, Stance},
    rotation::SigningKeys,
    signing::NoMac,
};
use std::{future::Future, net::IpAddr, pin::Pin, sync::Arc};
use zeroize::Zeroizing;

// No external requests. Only the real registration validator consumes the answer set.
struct Answers;
impl rtk_net::Dns for Answers {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>> {
        Box::pin(async move {
            let mut addresses = vec![IpAddr::from([93, 184, 216, 34])];
            if host == "mixed.invalid" {
                addresses.push(IpAddr::from([10, 0, 0, 2]));
            }
            Ok(addresses)
        })
    }
}

pub(super) async fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    signer: &SigningKey,
    now: Timestamp,
    pool: &ComputePool,
) -> Result<(), Error> {
    let tls = ClientTls::new(
        TrustRoots::Public,
        None,
        None,
        Arc::new(rtk_env::ManualClock::new(now)),
    )?;
    let network = Network::new(NetworkPolicy::default(), Arc::new(Answers), tls);
    let id = RegistrationId::from_bytes([3; 16]);
    let proposal = |url: &str| {
        Registration::propose(
            Config {
                id,
                kind: Kind::Egress,
                registrant: p(1),
                device: d(1),
                space: space(),
                operator: None,
                infrastructure: None,
                space_handle: "room".into(),
                sink_url: url.into(),
                sink_generation: Generation(1),
                capability: CapabilityRef(vec![1]),
                scope: EffectScope::Notify,
                stance: Stance::AtMostOnce,
                selector: "all".into(),
                expires: now.saturating_add(DurationMs::from_days(30)),
                signing_mode: SigningMode::Ed25519,
            },
            RegistrationChecks {
                right: Ok(()),
                space_allows: Ok(()),
                standing_approval: Ok(()),
                scope_right_and_approval: Ok(()),
                own_device: true,
            },
            &network,
            now,
        )
    };
    for (case, url) in [
        ("metadata", "https://169.254.169.254/hook"),
        ("private", "https://10.0.0.2/hook"),
        ("decimal address", "https://2130706433/hook"),
        ("mixed DNS", "https://mixed.invalid/hook"),
    ] {
        let checks = results.entry("H-LNK-5").or_default();
        checks.push(check(
            &format!("registration rejects {case}"),
            refused(proposal(url).await, Outcome::PolicyDenied),
        ));
        let challenge = url.replace("/hook", &format!("/.well-known/ratatoskr-sink/{id}"));
        let validation = match rtk_net::Destination::parse(&challenge) {
            Err(e) => Err(e),
            Ok(dest) => network.validate(dest, rtk_net::Limits::webhook()).await,
        };
        checks.push(check(
            &format!("origin challenge rejects {case}"),
            refused(validation, Outcome::PolicyDenied),
        ));
    }
    results.entry("H-LNK-5").or_default().push(check(
        "delivery and challenge HTTP drivers reject every redirect before reading the body",
        Network::check_response_status(http::StatusCode::OK).is_ok()
            && (300..400).all(|status| {
                http::StatusCode::from_u16(status).is_ok_and(|status| {
                    Network::check_response_status(status)
                        .is_err_and(|e| e.kind == rtk_net::ErrorKind::Redirect)
                })
            }),
    ));
    let mut registration = proposal("https://sink.invalid/hook").await?;
    super::origin::redirects(results, rng, signer, registration.config().clone()).await?;
    let source = "https://sender.invalid/";
    let make_event = |content| {
        FrozenEvent::egress(
            Egress {
                id: EventId::egress(id, message(), Generation(1))?,
                source,
                created: now,
                message: message(),
                ledger: LedgerId([3; 16]),
                provenance: "member",
                kind: &rtk_types::Kind::Text,
                content,
                attachment_handles: &[],
                burn: &BurnClass::none(),
                burn_by: None,
            },
            None,
        )
    };
    let frozen = make_event(Content::Text("accepted"))?;
    let different = make_event(Content::Text("modified"))?;
    let handle = rtk_types::SecretHandleId::from_bytes([1; 16]);
    let secret = make_event(Content::Secret(handle))?;
    results.entry("H-SEC-11").or_default().push(check(
        "webhook renders the secret handle in the frozen event",
        String::from_utf8_lossy(secret.bytes()).contains(&handle.to_string())
            && crate::secrets::Canary::from_bytes(vec![9; 32])?
                .scan(secret.bytes())
                .is_ok(),
    ));
    let old = Ed25519SigningKey::generate(rng);
    let old_pin = old.verifying_key();
    let current = Ed25519SigningKey::generate(rng);
    let current_pin = current.verifying_key();
    // The broker can sign an activity assertion without any underlying message.
    let ping = FrozenEvent::ping(
        EventId::new("activity-1")?,
        "https://broker.invalid/",
        now,
        rtk_webhooks::cloudevents::PingData {
            subscription: "subscription".into(),
            space: "room".into(),
            cursor: Some(1),
            kind: None,
            wake_granted: Some(rtk_types::WakeLevel::Normal),
        },
        false,
    )?;
    let broker = Ed25519SigningKey::generate(rng);
    let pin = broker.verifying_key();
    let signed_ping = SignedWebhookHeaders::sign(
        &[&WebhookSigner::Ed25519(broker)],
        ping.id().as_str(),
        now,
        ping.bytes(),
        &NoMac,
        pool,
    )
    .await?;
    let verify_ping = |keys| {
        rtk_webhooks::signing::verify(
            &signed_ping.webhook_id,
            &signed_ping.webhook_timestamp,
            &signed_ping.webhook_signature,
            ping.bytes(),
            keys,
            now,
            &NoMac,
            pool,
        )
    };
    let trusted = [TrustedKey::Ed25519(pin)];
    let unrelated = [TrustedKey::Ed25519(current_pin)];
    results.entry("H-ADV-4").or_default().push(check(
        crate::coverage::PING_PIN,
        verify_ping(&trusted).await?.webhook_id == ping.id().as_str()
            && refused(verify_ping(&unrelated).await, Outcome::SignatureInvalid),
    ));
    let checks = results.entry("H-LNK-6").or_default();
    checks.push(check(
        "same event cannot retry with different payload bytes",
        frozen.id() == different.id()
            && refused(
                FrozenEvent::restore(&different.snapshot()?, frozen.digest()),
                Outcome::HeaderMismatch,
            ),
    ));

    let mut keys = SigningKeys::new(Generation(1), WebhookSigner::Ed25519(old), 1)?;
    let queued = keys.queue(frozen.id().clone())?;
    let later = now.saturating_add(DurationMs::from_secs(1));
    keys.rotate(
        Generation(2),
        WebhookSigner::Ed25519(current),
        &mut registration,
        later,
    )?;
    let signers = keys.signers(frozen.id(), queued)?;
    let mut headers = http::HeaderMap::new();
    SignedWebhookHeaders::sign(
        &signers.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        frozen.id().as_str(),
        later,
        frozen.bytes(),
        &NoMac,
        pool,
    )
    .await?
    .insert_into(&mut headers)?;
    let declaration = Signed::sign(
        SenderProfile::ratatoskr(source.into(), SigningMode::Ed25519),
        signer,
    )?;
    let lease = SequencerLease::new(Generation(1), BrokerId([3; 32]));
    for (mode, placement) in [
        (
            "I-1",
            Placement::Member {
                member_controlled_domain: true,
                tls_passthrough: true,
                host_holds_secret: false,
            },
        ),
        ("I-2", Placement::Host),
    ] {
        let store = SqlitePrimaryStore::in_memory()?;
        store
            .advance_generation(space(), lease.generation, lease.holder)
            .await?;
        let ingest = |key| -> Result<_, Error> {
            Ok(IngestRegistration::new(
                IngestConfig {
                    id,
                    registrant: p(1),
                    device: d(1),
                    space: space(),
                    capability: CapabilityRef(vec![1]),
                    origin: "https://receiver.invalid".into(),
                },
                VerifiedProfile::from_signed(declaration.clone(), &signer.verifying_key())?,
                placement,
                false,
                Ok(()),
                DurationMs::from_days(30),
                vec![TrustedKey::Ed25519(key)],
            )?)
        };
        let current = ingest(current_pin)?;
        let original = ingest(old_pin)?;
        let body = || Zeroizing::new(frozen.bytes().to_vec());
        let first = original
            .verify(&headers, body(), later, &NoMac, pool)
            .await?;
        let replay = current
            .verify(&headers, body(), later, &NoMac, pool)
            .await?;
        checks.push(check(
            &format!("{mode} both signing generations verify the queued event"),
            first.payload().event_id == frozen.id().as_str()
                && first.dedup_key() == replay.dedup_key(),
        ));
        checks.push(check(
            &format!("{mode} rejects a signature over other bytes"),
            refused(
                current
                    .verify(
                        &headers,
                        Zeroizing::new(different.bytes().to_vec()),
                        later,
                        &NoMac,
                        pool,
                    )
                    .await,
                Outcome::SignatureInvalid,
            ),
        ));
        let mut accepted = 0;
        for event in [first, replay] {
            let mut tx = store.sequenced(space(), lease).await?;
            let key = event.dedup_key();
            if tx.get_dedup(key).await?.is_none() {
                tx.put_dedup(key, rtk_codec::to_vec(&event.into_payload()?)?)
                    .await?;
                accepted += 1;
            }
            tx.commit().await?;
        }
        checks.push(check(
            &format!("{mode} replay after commit admits one external event"),
            accepted == 1,
        ));
    }
    Ok(())
}
