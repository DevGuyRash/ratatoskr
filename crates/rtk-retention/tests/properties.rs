use proptest::prelude::*;
use rtk_retention::{audit, feed, report::FrankedReport};
proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn untrusted_parsers_never_panic_and_accept_only_canonical_encodings(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(value) = feed::decode_entry(&bytes) { prop_assert_eq!(rtk_codec::to_vec(&value).unwrap(), bytes.clone()); }
        if let Ok(value) = audit::decode_record(&bytes) { prop_assert_eq!(rtk_codec::to_vec(&value).unwrap(), bytes.clone()); }
        if let Ok(value) = FrankedReport::decode(&bytes) { let encoded = value.encode().unwrap(); prop_assert_eq!(encoded.as_slice(), bytes.as_slice()); }
    }
    #[test]
    fn sequencer_never_delivers_after_a_burn(actions in prop::collection::vec(any::<bool>(), 0..100)) {
        use rtk_retention::{copy::RecipientCopy, policy::{Ceiling, Envelope, TriggerFacts}};
        use rtk_types::{DurationMs, Generation, Timestamp};
        let e = Envelope::new(DurationMs::ZERO, Ceiling::Finite(DurationMs::from_days(1)), true, Generation(1)).unwrap();
        let class = rtk_proto::HeaderBurnClass::default();
        let mut copy = RecipientCopy::new(rtk_types::MessageRef { space: rtk_types::SpaceId::from_bytes([1; 16]), seq: rtk_types::Seq(1), header_digest: rtk_types::HeaderDigest::from_bytes([1; 32]) }, rtk_types::PrincipalId::from_bytes([1; 16]), Timestamp::UNIX_EPOCH);
        let mut burned = false;
        for burn in actions {
            if burn {
                prop_assert!(copy.evaluate(&e, &class, Timestamp::UNIX_EPOCH, TriggerFacts { explicit_burn_authorized: true, ..Default::default() }).unwrap().stop_retries, "burn stops retries");
                burned = true;
            } else {
                let result = copy.deliver(&e, &class, Timestamp::UNIX_EPOCH, TriggerFacts::default());
                prop_assert_eq!(result.unwrap().refusal.is_some(), burned);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn mutations_of_valid_wire_records_remain_bounded_and_canonical(index in any::<usize>(), replacement in any::<u8>()) {
        for original in [include_bytes!("golden/entry.rce").as_slice(), include_bytes!("golden/report.rce").as_slice(), include_bytes!("golden/audit-record.rce").as_slice(), include_bytes!("golden/feed-head.rce").as_slice()] {
            let mut bytes = original.to_vec();
            let offset = index % bytes.len(); bytes[offset] = replacement;
            if let Ok(report) = FrankedReport::decode(&bytes) { let encoded = report.encode().unwrap(); prop_assert_eq!(encoded.as_slice(), bytes.as_slice()); }
            if let Ok(entry) = feed::decode_entry(&bytes) { prop_assert_eq!(rtk_codec::to_vec(&entry).unwrap(), bytes.clone()); }
            if let Ok(record) = audit::decode_record(&bytes) { prop_assert_eq!(rtk_codec::to_vec(&record).unwrap(), bytes.clone()); }
            let limits = rtk_codec::Limits { max_size: 65_536, max_depth: 32, max_seq_len: 65_536 };
            if let Ok(head) = rtk_codec::from_slice_with_limits::<rtk_proto::Signed<feed::BurnFeedHead>>(&bytes, limits) { prop_assert_eq!(rtk_codec::to_vec(&head).unwrap(), bytes); }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn generated_journal_entries_always_exercise_successful_decode(position in 1u64..1000, generation in 0u64..1000, body in prop::collection::vec(any::<u8>(), 0..512)) {
        let entry = rtk_proto::JournalEntry::new(rtk_proto::Scope::Deployment, position, rtk_types::Generation(generation), rtk_proto::EntryHash([3;32]), rtk_proto::DedupKey([4;32]), body).unwrap();
        let bytes = rtk_codec::to_vec(&entry).unwrap();
        prop_assert_eq!(feed::decode_entry(&bytes).unwrap(), entry);
        prop_assert!(feed::decode_entry(&bytes[..bytes.len()-1]).is_err());
    }
}
