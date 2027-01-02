//! §§5.1, 21.2. Signed carry files, offline holds and resumption after a local write fails.
use super::*;
use rtk_crypto::{ComputePool, KeyStore, MemoryKeyStore};
use rtk_proto::{
    Bundle, BundleItem, FeedHead, FreshnessStamp, HighWaterMarks, KtTreeHead, QrPart, QrReassembly,
    SendMessage,
};
use rtk_sdk::{BundleImport, Endpoint, EndpointConfig, InboxState, KtTrust, TrustAnchors};
use rtk_store::EndpointStore;
use rtk_types::{OperationalDefaults, Param};
use std::sync::Arc;

pub(super) async fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    broker: &SigningKey,
    kt: KtTrust,
    pool: Arc<ComputePool>,
    notice: super::retention::NoticeSource,
) -> Result<(), Error> {
    let keys = Arc::new(MemoryKeyStore::new());
    let trust = TrustAnchors {
        kt,
        broker: broker.verifying_key(),
        org_roots: vec![],
        release_signers: vec![],
    };
    let config = |rng: &mut SeededRng| -> Result<_, Error> {
        Ok(EndpointConfig {
            keystore: keys.clone(),
            pool: pool.clone(),
            profiles: super::mls::profiles(rng)?,
            clock: Arc::new(rtk_env::ManualClock::new(now)),
            rng: Box::new(SeededRng::from_u64(701)),
            trust: trust.clone(),
            operations: rtk_policy::OperationRegistry::core(),
            wake: Default::default(),
        })
    };
    let dir = tempfile::tempdir().map_err(|_| Error::Worker)?;
    let path = dir.path().join("endpoint.db");
    let endpoint = Endpoint::create(EndpointStore::open(&path)?, config(rng)?).await?;
    let device = endpoint.device();
    let key = keys
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(|_| Error::Worker)?
        .ok_or(Error::Malformed)?;
    let stamp = FreshnessStamp {
        sequencer_generation: Generation(2),
        policy_generation: Generation(2),
        burn_feed_head: FeedHead {
            position: 1,
            hash: [1; 32],
        },
        revocation_feed_head: FeedHead {
            position: 2,
            hash: [2; 32],
        },
        kt_head: KtTreeHead {
            tree_size: 3,
            root_hash: [3; 32],
        },
        exported_at: now,
    };
    let mut marks = HighWaterMarks {
        sequencer_generation: Some(Generation(3)),
        policy_generation: Some(Generation(2)),
        burn_feed_head: Some(stamp.burn_feed_head),
        revocation_feed_head: Some(stamp.revocation_feed_head),
        kt_head: Some(stamp.kt_head),
    };
    let mut items = Vec::new();
    for class in [EffectClass::E2, EffectClass::E3] {
        let mut header = super::retention::request_header(rng, now)?;
        header.sender_device = device;
        header.effect_class = Some(class);
        let request = SendMessage {
            file_instruction: None,
            audit: None,
            parent_proof: None,
            header: Signed::sign(header, &key)?,
            mls: vec![1, 2, 3],
            device_generation: 1,
        };
        items.push(BundleItem::SignedOutbound(Signed::sign(request, &key)?));
    }
    let bytes = Bundle::seal(&key, device, space(), stamp, 1, 1, items)?.encode()?;
    let verified = rtk_proto::UnverifiedBundle::decode(&bytes)?.verify(&key.verifying_key())?;
    let stale = BundleImport::freshness(&verified.manifest().stamp, &marks)?;
    marks.sequencer_generation = Some(Generation(2));
    results.entry("H-OFF-1").or_default().push(check(
        "rolled-back manifest is bundle-stale and content stays history only",
        stale == Some(Outcome::BundleStale)
            && InboxState::bundle_hold(stale.as_ref()) == Some(InboxState::HistoryOnly)
            && BundleImport::freshness(&stamp, &marks)?.is_none()
            && InboxState::bundle_hold(None).is_none(),
    ));
    let stale_marks = HighWaterMarks {
        policy_generation: Some(Generation(3)),
        ..marks
    };
    let stale_policy = BundleImport::freshness(&verified.manifest().stamp, &stale_marks)?;
    let current = BundleImport::freshness(&verified.manifest().stamp, &marks)?;
    let bound = |parameter| Outcome::BoundViolated { parameter };
    let limits = OperationalDefaults::default();
    let checks = results.entry("H-OFF-4").or_default();
    checks.push(check(
        "byte and item limits include the maximum, refuse the next unit",
        BundleImport::check_limits(&limits, 268435456, 100000).is_ok()
            && refused(
                BundleImport::check_limits(&limits, 268435457, 1),
                bound(Param::BundleMaxSize),
            )
            && refused(
                BundleImport::check_limits(&limits, 1, 100001),
                bound(Param::BundleMaxItems),
            ),
    ));
    let part = |index, total| QrPart::new([8; 16], index, total, vec![index as u8]);
    let first = part(0, 2)?;
    let mut qr = QrReassembly::start(&first, now);
    let late = now.saturating_add(DurationMs::from_secs(601));
    checks.push(check(
        "incomplete QR sequence expires at ten minutes, 257 parts rejected",
        part(255, 256).is_ok()
            && refused(part(0, 257), bound(Param::BundleMaxQrParts))
            && qr.add(&first, now)?.is_none()
            && !qr.expired(now.saturating_add(DurationMs::from_secs(600)))
            && refused(
                qr.add(&part(1, 2)?, late),
                bound(Param::BundleReassemblyTimeout),
            ),
    ));
    // Observe the SDK's import-progress rows on this disposable database. An
    // AFTER trigger aborts the second transaction, leaving the first durable.
    let db = rusqlite::Connection::open(&path).map_err(|_| Error::Worker)?;
    let sql = |s: &str| db.execute_batch(s).map_err(|_| Error::Worker);
    sql("CREATE TABLE audit(k BLOB PRIMARY KEY);
         CREATE TRIGGER observe BEFORE INSERT ON sdk_records WHEN NEW.kind='import-progress' BEGIN INSERT INTO audit VALUES(NEW.key); END;
         CREATE TRIGGER stop AFTER INSERT ON sdk_records WHEN NEW.kind='import-progress' AND (SELECT COUNT(*) FROM audit)>1 BEGIN SELECT RAISE(ABORT,'interrupt import'); END;")?;
    let count = || {
        db.query_row("SELECT COUNT(*) FROM audit", [], |row| row.get::<_, u32>(0))
            .map_err(|_| Error::Worker)
    };
    for (size, items, parameter) in [
        (bytes.len() as u64 - 1, 2, Param::BundleMaxSize),
        (limits.bundle_max_size, 1, Param::BundleMaxItems),
    ] {
        endpoint
            .configure_operational_defaults(OperationalDefaults {
                bundle_max_size: size,
                bundle_max_items: items,
                ..limits.clone()
            })
            .await?;
        checks.push(check(
            "SDK rejects an oversized import before writing any progress",
            refused(
                endpoint.import_bundle(bytes.clone()).await,
                bound(parameter),
            ) && count()? == 0,
        ));
    }
    endpoint.configure_operational_defaults(limits).await?;
    let interrupted = endpoint.import_bundle(bytes.clone()).await;
    drop(endpoint);
    checks.push(check(
        "interrupted import commits one item before the injected write failure",
        matches!(interrupted,Err(rtk_sdk::SdkError::Store(rtk_store::StoreError::Backend(ref reason))) if reason.contains("interrupt import")) && count()? == 1,
    ));
    sql("DROP TRIGGER stop;")?;
    let endpoint = Endpoint::open(EndpointStore::open(&path)?, config(rng)?).await?;
    let resumed = endpoint.import_bundle(bytes.clone()).await?;
    let repeated = endpoint.import_bundle(bytes).await?;
    checks.push(check(
        "reopen processes the remaining item exactly once and replay writes nothing",
        resumed == repeated && count()? == 2,
    ));
    results.entry("H-OFF-1").or_default().push(check(
        "restored endpoint without synchronized feeds holds offline-stale",
        resumed.freshness == Some(Outcome::OfflineStale)
            && InboxState::bundle_hold(resumed.freshness.as_ref())
                == Some(InboxState::Held(Outcome::OfflineStale)),
    ));
    results.entry("H-OFF-2").or_default().push(check(
        "signed E2 and E3 outbound requests grant no execution authority to the importing endpoint",
        resumed.items.len() == 2
            && resumed.items.iter().enumerate().all(|(i, item)| {
                item.index == i && item.outcome == Some(Outcome::CapabilityAbsent)
            }),
    ));
    let mut gated = verified.items().len() == 2;
    for (class, item) in [EffectClass::E2, EffectClass::E3]
        .into_iter()
        .zip(verified.items())
    {
        let BundleItem::SignedOutbound(outbound) = item else {
            return Err(Error::Malformed);
        };
        let message = outbound.verify(&key.verifying_key())?;
        let header = message.header.verify(&key.verifying_key())?;
        let gate = |freshness: Option<&Outcome>| {
            let authority = match InboxState::bundle_hold(freshness) {
                Some(InboxState::HistoryOnly) => Err(Outcome::BundleStale),
                Some(InboxState::Held(reason)) => Err(reason),
                Some(_) => Err(Outcome::PolicyDenied),
                None => Ok(()),
            };
            rtk_delivery::EffectChecks {
                authority,
                budget: Ok(()),
                burn: Ok(()),
                consent: Ok(()),
                current_holder: device,
                claim_generation: header.claim_generation,
                lease_expires: now.saturating_add(DurationMs::from_secs(60)),
                deadline: now.saturating_add(DurationMs::from_secs(60)),
                evidence_complete: true,
                broker_regressed: false,
            }
            .check(device, header.claim_generation, now)
        };
        gated &= header.effect_class == Some(class)
            && gate(current.as_ref()).is_ok()
            && refused(gate(stale_policy.as_ref()), Outcome::BundleStale)
            && refused(gate(resumed.freshness.as_ref()), Outcome::OfflineStale);
    }
    results
        .entry("H-OFF-2")
        .or_default()
        .push(check(crate::coverage::STALE_BUNDLE, gated));
    super::bridge::run(results, rng, &endpoint, &key, now, pool, notice).await
}
