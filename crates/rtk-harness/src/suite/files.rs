//! H-EFF-2, §§7.9, 8.4, 15.4, 19 and 21.2. One upload, several
//! messages and two readers of one principal. Only generated fixtures enter
//! the disposable primary. No file association goes to a runtime trace.
use super::*;
use crate::store::PrimaryFixture;
use rtk_broker::blob::Binding;
use rtk_proto::{BrokerId, DedupKey, files::FileEnd};
use rtk_retention::{copy::ReadClaims, integrity::DeviceAuthority, policy::AttachmentFloors};
use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease, StateTable};
use rtk_types::RetentionClass;

/// Run the file portion of the standing catalogue against a primary and its
/// own backup mechanism. Both serializations of the competing claims run.
pub fn file_scenario_on(
    seed: u64,
    database: impl PrimaryFixture,
) -> Result<Vec<(String, bool)>, Error> {
    let now = Timestamp::from_millis(1000 + seed % 1000);
    let after = |secs| now.saturating_add(DurationMs::from_secs(secs));
    let mut rng = SeededRng::from_u64(seed);
    let body = vec![87; rtk_crypto::CHUNK_SIZE + 1];
    let (chunks, sealed) = rtk_crypto::seal_attachment(&mut rng, &body)?;
    let key = DedupKey(sealed.ciphertext_hash);
    let mut checks = Vec::new();
    let class = RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1)))
        .ok_or(Error::Malformed)?;
    let mut changes = AttachmentFloors::default();
    changes.publish(now, class);
    let target = message();
    let shared = MessageRef {
        seq: Seq(2),
        header_digest: HeaderDigest::from_bytes([2; 32]),
        ..target
    };
    let later = MessageRef {
        seq: Seq(3),
        header_digest: HeaderDigest::from_bytes([3; 32]),
        ..target
    };
    let mut binding = Binding::default();
    binding.bind(
        target,
        now,
        class,
        FileEnd::After(DurationMs::from_secs(120)).deadline(now),
    );
    binding.bind(shared, now, class, FileEnd::At(after(60)).deadline(now));
    let once = HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    };
    let left = SigningKey::generate(&mut rng, KeyClass::Device);
    let right = SigningKey::generate(&mut rng, KeyClass::Device);
    let principal = p(2);
    let devices = BTreeMap::from([
        (
            d(2),
            DeviceAuthority {
                principal,
                key: left.verifying_key(),
            },
        ),
        (
            d(3),
            DeviceAuthority {
                principal,
                key: right.verifying_key(),
            },
        ),
    ]);
    let mut interrupted = None;
    for (winner, signer, other) in [(d(2), &left, d(3)), (d(3), &right, d(2))] {
        let mut views = ReadClaims::new(target, principal, &once)?;
        views.claim(winner)?;
        let receipt = Signed::sign(
            Receipt::new(
                ReceiptKind::DispatchAttempted,
                ReceiptSubject::Message(target),
                Issuer::Device(winner),
                now,
            )?,
            signer,
        )?;
        let permit = views.record_attempt(&receipt, &devices)?;
        let denied = refused(views.claim(other), Outcome::PolicyDenied);
        let fetch = |device, index: usize| {
            (views.open_for(device) && binding.readable(target, &changes, now))
                .then(|| chunks.get(index))
                .flatten()
        };
        let first = fetch(winner, 0).ok_or(Error::Malformed)?;
        checks.push(check(
            "only the winning device can resume the interrupted view",
            permit.ordinal() == 1
                && denied
                && fetch(other, 0).is_none()
                && fetch(other, 1).is_none()
                && rtk_crypto::open_attachment(&sealed.key, sealed.ciphertext_hash, &[first])
                    .is_err()
                && rtk_crypto::open_attachment(
                    &sealed.key,
                    sealed.ciphertext_hash,
                    &[first, fetch(winner, 1).ok_or(Error::Malformed)?],
                )? == body,
        ));
        interrupted = Some(views);
    }
    let mut views = interrupted.ok_or(Error::Malformed)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Worker)?;
    let primary = database.open(&runtime)?;
    let lease = SequencerLease::new(Generation(1), BrokerId([1; 32]));
    runtime.block_on(primary.advance_generation(space(), lease.generation, lease.holder))?;
    let persist = |binding: &Binding, views: &ReadClaims| -> Result<(), Error> {
        runtime.block_on(async {
            let mut tx = primary.sequenced(space(), lease).await?;
            tx.put(
                StateTable::Registers,
                key,
                rtk_codec::to_vec(&(binding, views))?,
            )
            .await?;
            tx.commit().await?;
            Ok(())
        })
    };
    persist(&binding, &views)?;
    let backup = database.backup(&runtime)?;
    let checkpoint = changes.checkpoint();

    // Another acceptance and a burn land after backup. The authority
    // journal carries the burn and the intervening hold, never the use map.
    binding.bind(later, after(1), class, None);
    let burned = BTreeMap::from([(target.seq, after(2))]);
    let chunk = |binding: &Binding, index, at| {
        if views.open_for(d(3)) && binding.readable(target, &changes, at) {
            chunks.get(index)
        } else {
            None
        }
    };
    let before = chunk(&binding, 0usize, after(1)).is_some();
    binding.end(&burned, &changes, after(2));
    let stopped = chunk(&binding, 1, after(2)).is_none();
    let posted = |message, at| {
        rtk_delivery::bridge_route(
            &rtk_delivery::BridgeAuthorization {
                attachment: Ok(()),
                approval: Ok(()),
                operator_declared: true,
                direct_space: false,
                secret: false,
                per_principal_burn: message == target,
                consent: Ok(()),
                burn: binding
                    .readable(message, &changes, at)
                    .then_some(())
                    .ok_or(Outcome::TargetBurned),
                authority: Ok(()),
                network: Ok(()),
                relay_header_protection: true,
            },
            false,
        ) == rtk_delivery::BridgeRoute::Content
    };
    checks.push(check(
        "burn between chunks closes only the named use",
        before
            && stopped
            && !posted(target, after(2))
            && binding.readable(shared, &changes, after(2))
            && binding.readable(later, &changes, after(2)),
    ));
    checks.push(check(
        "an effect retry cannot export an ended file through another live use",
        posted(shared, after(59)) && !posted(shared, after(60)) && posted(later, after(60)),
    ));
    let _ = views.recover_unconfirmed();
    persist(&binding, &views)?;
    changes.record(after(61), DurationMs::from_secs(90));
    changes.record(after(62), DurationMs::ZERO);
    database.restore(&runtime, &backup)?;
    let bytes = runtime
        .block_on(async {
            let mut tx = primary.sequenced(space(), lease).await?;
            tx.get(StateTable::Registers, key).await
        })?
        .ok_or(Error::Malformed)?;
    let (mut restored, mut views): (Binding, ReadClaims) = rtk_codec::from_slice(&bytes)?;
    let start = after(63);
    restored.end(&burned, &changes, start);
    let due = restored.preserve(
        &changes,
        start,
        start.saturating_add(changes.peak_since(checkpoint)),
    );
    checks.push(check(
        "restore closes the interrupted view without refunding it",
        views.recover_unconfirmed() == Some(Outcome::ViewConsumedUnconfirmed)
            && views.consumed()
            && !views.open_for(d(3))
            && refused(views.claim(d(2)), Outcome::TargetBurned),
    ));
    checks.push(check(
        "restore preserves shared bytes but grants no post-backup use",
        due == after(153)
            && !restored.readable(target, &changes, start)
            && !restored.readable(shared, &changes, start)
            && !restored.readable(later, &changes, start),
    ));
    Ok(checks)
}
