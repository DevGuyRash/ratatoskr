//! Notice and authority-journal compatibility and golden bytes (architecture §4.2,
//! PRD §8.5–§8.6, §19, §22.8). Legacy schemas are specified independently of the current structs.

use super::{AuthorityData, AuthorityRecord, authority_record};
use crate::wire::{LogRecord, Notice, NoticeDeliver, NoticeRecord};
use rtk_proto::{AuthorityEvent, Signed, SignedAnnotation, Tombstone};
use rtk_types::Timestamp;
use serde::Serialize;

#[derive(Serialize)]
struct LegacyDeliver {
    annotation: SignedAnnotation,
    notice: Notice,
}

#[derive(Serialize)]
struct LegacyRecord {
    accepted_at: Timestamp,
    epoch: u64,
    notice: Notice,
}

#[derive(Serialize)]
struct LegacyData {
    card: Option<crate::authority::StoredCard>,
    credential: Option<Signed<rtk_proto::PrincipalCredential>>,
    delivery: Option<crate::delivery_outcome::DeliveryHistory>,
}

#[derive(Serialize)]
struct LegacyAuthorityRecord {
    event: AuthorityEvent,
    data: LegacyData,
}

fn sample<T: serde::de::DeserializeOwned + Serialize>(name: &str) -> T {
    let vectors = include_str!("../../rtk-proto/tests/golden/vectors.txt");
    let hex = vectors
        .lines()
        .find_map(|line| {
            let (key, hex) = line.split_once(' ')?;
            (key == name).then_some(hex)
        })
        .unwrap();
    rtk_codec::from_slice(&data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap()).unwrap()
}

#[test]
fn notice_and_authority_schemas_preserve_legacy_records_and_match_golden_bytes() {
    let tombstone: Signed<Tombstone> = sample("signed-tombstone");
    let annotation: SignedAnnotation = sample("signed-annotation");
    let burn = tombstone.statement.notice().unwrap();
    let notice = Notice::Burn(burn.clone());
    let event = AuthorityEvent::Burn(burn);
    let delivered = LegacyDeliver {
        annotation: annotation.clone(),
        notice: notice.clone(),
    };
    let record = LegacyRecord {
        accepted_at: annotation.statement.delivered_at,
        epoch: 3,
        notice: notice.clone(),
    };
    let legacy = LegacyAuthorityRecord {
        event: event.clone(),
        data: LegacyData {
            card: None,
            credential: None,
            delivery: None,
        },
    };
    let old_delivery = rtk_codec::to_vec(&delivered).unwrap();
    let old_record = rtk_codec::to_vec(&record).unwrap();
    let old_journal = rtk_codec::to_vec(&legacy).unwrap();
    let decoded: NoticeDeliver = rtk_codec::from_slice(&old_delivery).unwrap();
    assert_eq!(decoded.notice, notice);
    assert_eq!(decoded.annotation, annotation);
    assert!(decoded.burn_proof.is_none());
    let decoded: NoticeRecord = rtk_codec::from_slice(&old_record).unwrap();
    assert_eq!(decoded.notice, notice);
    assert_eq!(decoded.epoch, 3);
    assert!(decoded.burn_proof.is_none());
    let (decoded, data) = authority_record(&old_journal).unwrap();
    assert_eq!(decoded, event);
    assert!(data.burn_proof.is_none());

    // Exercise the enclosing log's real strict decode path, not only its payload.
    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    enum LegacyLog {
        Notice(LegacyRecord),
    }
    let bytes = rtk_codec::to_vec(&LegacyLog::Notice(record)).unwrap();
    assert!(
        matches!(LogRecord::decode(&bytes).unwrap(), LogRecord::Notice(n) if n.burn_proof.is_none())
    );

    let mut vectors = vec![
        ("legacy-notice-deliver", old_delivery),
        ("legacy-notice-record", old_record),
        (
            "legacy-authority-data",
            rtk_codec::to_vec(&legacy.data).unwrap(),
        ),
        ("legacy-authority-record", old_journal),
    ];
    for (suffix, proof) in [
        ("empty", None),
        ("proof", Some(Box::new((tombstone, annotation.clone())))),
    ] {
        let delivery = NoticeDeliver {
            legacy_encoding: false,
            annotation: annotation.clone(),
            notice: notice.clone(),
            burn_proof: proof.clone(),
        };
        let record = NoticeRecord {
            legacy_encoding: false,
            accepted_at: annotation.statement.delivered_at,
            epoch: 3,
            notice: notice.clone(),
            burn_proof: proof.clone(),
        };
        let data = AuthorityData {
            burn_proof: proof.clone(),
            ..Default::default()
        };
        let delivery_bytes = rtk_codec::to_vec(&delivery).unwrap();
        let record_bytes = rtk_codec::to_vec(&record).unwrap();
        let data_bytes = rtk_codec::to_vec(&data).unwrap();
        assert_eq!(
            rtk_codec::from_slice::<NoticeDeliver>(&delivery_bytes).unwrap(),
            delivery
        );
        assert_eq!(
            rtk_codec::from_slice::<NoticeRecord>(&record_bytes).unwrap(),
            record
        );
        assert_eq!(
            rtk_codec::from_slice::<AuthorityData>(&data_bytes)
                .unwrap()
                .burn_proof,
            proof
        );
        let journal = rtk_codec::to_vec(&AuthorityRecord {
            event: event.clone(),
            data,
        })
        .unwrap();
        assert_eq!(authority_record(&journal).unwrap().1.burn_proof, proof);
        vectors.push((
            if suffix == "empty" {
                "notice-deliver-empty"
            } else {
                "notice-deliver-proof"
            },
            delivery_bytes,
        ));
        vectors.push((
            if suffix == "empty" {
                "notice-record-empty"
            } else {
                "notice-record-proof"
            },
            record_bytes,
        ));
        vectors.push((
            if suffix == "empty" {
                "authority-data-empty"
            } else {
                "authority-data-proof"
            },
            data_bytes,
        ));
        vectors.push((
            if suffix == "empty" {
                "authority-record-empty"
            } else {
                "authority-record-proof"
            },
            journal,
        ));
    }
    let rendered: String = vectors
        .iter()
        .map(|(name, bytes)| format!("{name} {}\n", data_encoding::HEXLOWER.encode(bytes)))
        .collect();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/notices.txt");
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(rendered, std::fs::read_to_string(path).unwrap());
}

#[test]
fn compatibility_does_not_default_other_missing_fields_or_accept_unknown_fields() {
    #[derive(Serialize)]
    struct OnlyNotice {
        notice: Notice,
    }
    let bytes = rtk_codec::to_vec(&OnlyNotice {
        notice: Notice::Burn(sample("burn-notice")),
    })
    .unwrap();
    assert!(rtk_codec::from_slice::<NoticeDeliver>(&bytes).is_err());
    assert!(rtk_codec::from_slice::<NoticeRecord>(&bytes).is_err());
    #[derive(Serialize)]
    struct OnlyCard {
        card: Option<crate::authority::StoredCard>,
    }
    let bytes = rtk_codec::to_vec(&OnlyCard { card: None }).unwrap();
    assert!(rtk_codec::from_slice::<AuthorityData>(&bytes).is_err());
    let mut bytes = rtk_codec::to_vec(&LegacyData {
        card: None,
        credential: None,
        delivery: None,
    })
    .unwrap();
    bytes[2] = b'x'; // A canonical, unknown field replacing `card`.
    assert!(rtk_codec::from_slice::<AuthorityData>(&bytes).is_err());
    let mut bytes = rtk_codec::to_vec(&AuthorityData::default()).unwrap();
    bytes.push(0);
    assert!(matches!(
        rtk_codec::from_slice::<AuthorityData>(&bytes),
        Err(rtk_codec::Error::TrailingBytes(_))
    ));
}

proptest::proptest! {
    #[test]
    fn untrusted_notice_and_journal_bytes_never_panic(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..4096),
    ) {
        // §22.8 requires typed refusal, without a panic, for hostile parser input.
        let _ = rtk_codec::from_slice::<NoticeDeliver>(&bytes);
        let _ = rtk_codec::from_slice::<NoticeRecord>(&bytes);
        let _ = rtk_codec::from_slice::<AuthorityData>(&bytes);
    }
}
