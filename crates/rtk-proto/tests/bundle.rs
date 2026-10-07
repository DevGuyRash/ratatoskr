//! Bundles (§5.1): the signed freshness stamp, the bounded parser, export splitting, and QR
//! reassembly. A limit violation is a typed error and nothing is returned, so nothing can be
//! partially applied.

mod common;

use common::*;
use rtk_proto::*;
use rtk_types::defaults::BUNDLE_REASSEMBLY_TIMEOUT;
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

#[test]
fn a_bundle_round_trips_and_its_stamp_is_signed_by_the_exporter() {
    let keys = keys();
    let bundle = bundle(&keys);
    let file = bundle.encode().unwrap();
    let unverified = UnverifiedBundle::decode(&file).unwrap();
    assert_eq!(unverified.exporter(), device());
    assert_eq!(unverified.space(), space());
    let back = unverified.verify(&keys.device.verifying_key()).unwrap();
    assert_eq!(back, bundle);
    assert_eq!(back.items().len(), 4);
    assert_eq!(back.manifest().stamp, stamp());
}

#[test]
fn a_bundle_over_256_mib_is_refused_unread() {
    let oversized = vec![0u8; MAX_BUNDLE_LEN + 1];
    let error = UnverifiedBundle::decode(&oversized).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:bundle-max-size"
    );
}

#[test]
fn a_bundle_over_100000_items_is_refused_before_any_item_is_read() {
    // The struct map's first key is `items` (shorter keys sort first); declare 100,001 items.
    let mut file = vec![0x02];
    rtk_codec::write_bytes(&mut file, b"items");
    rtk_codec::write_uvarint(&mut file, MAX_BUNDLE_ITEMS as u64 + 1);
    let error = UnverifiedBundle::decode(&file).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:bundle-max-items"
    );

    let keys = keys();
    let item = BundleItem::Welcome {
        space: space(),
        invitee: other_device(),
        mls: Vec::new(),
    };
    let error = Bundle::seal(
        &keys.device,
        device(),
        space(),
        stamp(),
        1,
        1,
        vec![item; MAX_BUNDLE_ITEMS + 1],
    )
    .unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:bundle-max-items"
    );
}

#[derive(Serialize, Deserialize)]
struct Wire {
    manifest: Signed<BundleManifest>,
    items: Vec<ByteBuf>,
}

/// `file` with its manifest edited by `edit` and left unsigned again: what a courier who rewrites
/// the stamp produces.
fn with_edited_manifest(file: &[u8], edit: impl FnOnce(&mut BundleManifest)) -> Vec<u8> {
    let mut wire: Wire = rtk_codec::from_slice(file).unwrap();
    edit(&mut wire.manifest.statement);
    rtk_codec::to_vec(&wire).unwrap()
}

#[test]
fn a_bundle_is_not_trusted_until_the_exporters_signature_verifies() {
    let keys = keys();
    let file = bundle(&keys).encode().unwrap();

    // A courier who raises the stamp parses, but never verifies.
    let forged = with_edited_manifest(&file, |manifest| {
        manifest.stamp.revocation_feed_head.position += 100;
    });
    let unverified = UnverifiedBundle::decode(&forged).unwrap();
    assert_eq!(
        unverified
            .verify(&keys.device.verifying_key())
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );

    // A genuine bundle checked under a key that is not its exporter's, or of another class.
    for key in [
        keys.other_device.verifying_key(),
        keys.broker.verifying_key(),
    ] {
        let unverified = UnverifiedBundle::decode(&file).unwrap();
        assert!(unverified.verify(&key).is_err());
    }
}

#[test]
fn items_must_match_the_signed_manifest() {
    let keys = keys();
    let mut wire: Wire = rtk_codec::from_slice(&bundle(&keys).encode().unwrap()).unwrap();
    wire.items.pop();
    let file = rtk_codec::to_vec(&wire).unwrap();
    assert_eq!(
        UnverifiedBundle::decode(&file).unwrap_err(),
        ProtoError::Invalid("bundle items do not match the manifest")
    );
}

#[test]
fn freshness_marks_decide_stale_and_offline_stale_content() {
    let stamp = stamp();
    let fresh = HighWaterMarks {
        sequencer_generation: Some(Generation(2)),
        policy_generation: Some(Generation(3)),
        burn_feed_head: Some(stamp.burn_feed_head),
        revocation_feed_head: Some(stamp.revocation_feed_head),
        kt_head: Some(stamp.kt_head),
    };
    assert!(stamp.rolled_back(&fresh).is_empty());
    assert!(FreshnessStamp::missing(&fresh).is_empty());

    // T-BUN-2: the endpoint's revocation feed is newer than the stamp.
    let ahead = HighWaterMarks {
        revocation_feed_head: Some(FeedHead {
            position: stamp.revocation_feed_head.position + 1,
            hash: [0; 32],
        }),
        policy_generation: Some(Generation(9)),
        ..fresh
    };
    assert_eq!(
        stamp.rolled_back(&ahead),
        vec![Mark::PolicyGeneration, Mark::RevocationFeed]
    );

    // T-BUN-3: a restored endpoint has no marks.
    let restored = HighWaterMarks::default();
    assert!(stamp.rolled_back(&restored).is_empty());
    assert_eq!(FreshnessStamp::missing(&restored).len(), 5);
}

#[test]
fn a_head_at_the_same_position_with_another_hash_is_a_fork_not_a_fresh_mark() {
    let stamp = stamp();
    let fresh = HighWaterMarks {
        sequencer_generation: Some(stamp.sequencer_generation),
        policy_generation: Some(stamp.policy_generation),
        burn_feed_head: Some(stamp.burn_feed_head),
        revocation_feed_head: Some(stamp.revocation_feed_head),
        kt_head: Some(stamp.kt_head),
    };
    assert!(stamp.rolled_back(&fresh).is_empty());
    assert!(stamp.contradicted(&fresh).is_empty());

    // Equivocation on each feed and on the KT tree: same position or size, another hash.
    let forked_burn = HighWaterMarks {
        burn_feed_head: Some(FeedHead {
            hash: [0xbb; 32],
            ..stamp.burn_feed_head
        }),
        ..fresh
    };
    let forked_revocation = HighWaterMarks {
        revocation_feed_head: Some(FeedHead {
            hash: [0xcc; 32],
            ..stamp.revocation_feed_head
        }),
        ..fresh
    };
    let forked_kt = HighWaterMarks {
        kt_head: Some(KtTreeHead {
            root_hash: [0xdd; 32],
            ..stamp.kt_head
        }),
        ..fresh
    };
    for (marks, mark) in [
        (forked_burn, Mark::BurnFeed),
        (forked_revocation, Mark::RevocationFeed),
        (forked_kt, Mark::Kt),
    ] {
        assert_eq!(stamp.rolled_back(&marks), vec![mark], "{mark:?}");
        assert_eq!(stamp.contradicted(&marks), vec![mark], "{mark:?}");
    }

    // A head ahead of the stamp is stale, not contradicted; one behind it is neither, because
    // the stamp is then the fresher side and its hash cannot be compared at another position.
    let ahead = HighWaterMarks {
        burn_feed_head: Some(FeedHead {
            position: stamp.burn_feed_head.position + 1,
            hash: [0xee; 32],
        }),
        ..fresh
    };
    assert_eq!(stamp.rolled_back(&ahead), vec![Mark::BurnFeed]);
    assert!(stamp.contradicted(&ahead).is_empty());
    let behind = HighWaterMarks {
        burn_feed_head: Some(FeedHead {
            position: stamp.burn_feed_head.position - 1,
            hash: [0xee; 32],
        }),
        kt_head: Some(KtTreeHead {
            tree_size: stamp.kt_head.tree_size - 1,
            root_hash: [0xee; 32],
        }),
        ..fresh
    };
    assert!(stamp.rolled_back(&behind).is_empty());
    assert!(stamp.contradicted(&behind).is_empty());
}

#[test]
fn a_large_export_splits_into_numbered_bundles_within_the_limits() {
    let keys = keys();
    let items: Vec<BundleItem> = (0..50u8)
        .map(|i| BundleItem::Welcome {
            space: space(),
            invitee: other_device(),
            mls: vec![i; 300],
        })
        .collect();
    let max_len = 4096 + 1500;
    let groups = split_export(items.clone(), max_len, 3).unwrap();
    assert!(groups.len() > 1);
    assert_eq!(groups.iter().map(Vec::len).sum::<usize>(), items.len());
    let count = u32::try_from(groups.len()).unwrap();
    let mut rejoined = Vec::new();
    for (number, group) in groups.into_iter().enumerate() {
        assert!(group.len() <= 3);
        let number = u32::try_from(number + 1).unwrap();
        let bundle = Bundle::seal(
            &keys.device,
            device(),
            space(),
            stamp(),
            number,
            count,
            group,
        )
        .unwrap();
        let file = bundle.encode().unwrap();
        assert!(
            file.len() <= max_len,
            "bundle {number} is {} bytes",
            file.len()
        );
        let verified = UnverifiedBundle::decode(&file)
            .unwrap()
            .verify(&keys.device.verifying_key())
            .unwrap();
        rejoined.extend(verified.items().to_vec());
    }
    assert_eq!(rejoined, items);

    let too_big = vec![BundleItem::Welcome {
        space: space(),
        invitee: other_device(),
        mls: vec![0; 10_000],
    }];
    assert!(split_export(too_big, max_len, 3).is_err());
}

#[test]
fn a_qr_sequence_reassembles_in_any_order() {
    let keys = keys();
    let file = bundle(&keys).encode().unwrap();
    let parts = qr_parts([1; 16], &file, 512).unwrap();
    assert!(parts.len() > 1);
    let scanned: Vec<QrPart> = parts
        .iter()
        .rev()
        .map(|p| QrPart::decode(&p.encode().unwrap()).unwrap())
        .collect();
    let mut reassembly = QrReassembly::start(&scanned[0], T0);
    let mut result = None;
    for (index, part) in scanned.iter().enumerate() {
        // A repeated scan of the same part is harmless.
        reassembly.add(part, at(1_000)).unwrap();
        result = reassembly.add(part, at(1_000 + index as u64)).unwrap();
    }
    let bytes = result.expect("complete");
    assert_eq!(bytes, file);
    let verified = UnverifiedBundle::decode(&bytes)
        .unwrap()
        .verify(&keys.device.verifying_key())
        .unwrap();
    assert_eq!(verified, bundle(&keys));
}

#[test]
fn more_than_256_qr_parts_are_refused() {
    let error = qr_parts([1; 16], &[0u8; 257], 1).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:bundle-max-qr-parts"
    );
    assert!(qr_parts([1; 16], &[0u8; 256], 1).is_ok());
    assert!(QrPart::new([1; 16], 0, 257, Vec::new()).is_err());
    // A decoded part that claims 257 parts is refused too.
    let mut bytes = QrPart::new([1; 16], 0, 256, Vec::new())
        .unwrap()
        .encode()
        .unwrap();
    let mut total = Vec::new();
    rtk_codec::write_bytes(&mut total, b"total");
    let at = bytes
        .windows(total.len())
        .position(|w| w == total.as_slice())
        .unwrap()
        + total.len();
    let mut patched = Vec::new();
    rtk_codec::write_uvarint(&mut patched, 257);
    let mut old = Vec::new();
    rtk_codec::write_uvarint(&mut old, 256);
    bytes.splice(at..at + old.len(), patched);
    assert_eq!(
        QrPart::decode(&bytes).unwrap_err().outcome().to_string(),
        "bound-violated:bundle-max-qr-parts"
    );
}

#[test]
fn a_qr_part_never_exceeds_the_limit_its_own_decoder_enforces() {
    // The largest data a part can carry is what leaves room for the envelope.
    let fits = |len: usize| QrPart::new([5; 16], 255, 256, vec![9; len]);
    let largest = (0..=MAX_QR_PART_LEN)
        .rev()
        .find(|len| fits(*len).is_ok())
        .expect("some part fits");
    assert!(largest < MAX_QR_PART_LEN, "the envelope takes room");
    let part = fits(largest).unwrap();
    let encoded = part.encode().unwrap();
    assert!(encoded.len() <= MAX_QR_PART_LEN);
    assert_eq!(QrPart::decode(&encoded).unwrap(), part);

    // One byte more is refused where the part is built, with the decoder's own error.
    let error = fits(largest + 1).unwrap_err();
    assert!(matches!(
        error,
        ProtoError::FrameTooLarge {
            limit: MAX_QR_PART_LEN,
            ..
        }
    ));
    assert_eq!(error.outcome(), Outcome::Malformed);

    // Cutting a file at the limit leaves no room for the envelope, so it is refused instead of
    // producing parts a scanner would reject; a cut that leaves room round-trips.
    let file = vec![3u8; 3 * MAX_QR_PART_LEN];
    assert!(qr_parts([6; 16], &file, MAX_QR_PART_LEN).is_err());
    let parts = qr_parts([6; 16], &file, largest).unwrap();
    let mut reassembly = QrReassembly::start(&parts[0], T0);
    let mut result = None;
    for part in &parts {
        let scanned = QrPart::decode(&part.encode().unwrap()).unwrap();
        result = reassembly.add(&scanned, T0).unwrap();
    }
    assert_eq!(result.expect("complete"), file);
}

#[test]
fn an_incomplete_qr_sequence_times_out_after_ten_minutes() {
    let parts = qr_parts([2; 16], &[7u8; 100], 10).unwrap();
    let mut reassembly = QrReassembly::start(&parts[0], T0);
    assert_eq!(reassembly.add(&parts[0], T0).unwrap(), None);
    let deadline = T0.saturating_add(BUNDLE_REASSEMBLY_TIMEOUT);
    assert!(!reassembly.expired(deadline));
    let late = deadline.saturating_add(DurationMs::from_millis(1));
    assert!(reassembly.expired(late));
    let error = reassembly.add(&parts[1], late).unwrap_err();
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:bundle-reassembly-timeout"
    );
}

#[test]
fn foreign_and_conflicting_parts_are_refused() {
    let parts = qr_parts([3; 16], &[7u8; 100], 10).unwrap();
    let mut reassembly = QrReassembly::start(&parts[0], T0);
    let foreign = qr_parts([4; 16], &[7u8; 100], 10).unwrap();
    assert!(reassembly.add(&foreign[1], T0).is_err());
    reassembly.add(&parts[1], T0).unwrap();
    let conflicting = QrPart::new([3; 16], 1, parts[1].total(), vec![0; 10]).unwrap();
    assert_eq!(
        reassembly.add(&conflicting, T0).unwrap_err(),
        ProtoError::Invalid("conflicting QR part")
    );
}
