//! PRD §3.5/§7.10: imported history cannot impersonate a reconciler or remove a known mark.
use rtk_labels::{
    LabelHistory,
    labels::{ExposureMark, ExposureRecord, HistoryRecord, Position},
};
use rtk_types::{Generation, Timestamp};
use serde::Serialize;
// Construct the public RCE input at this trust boundary, including a forged peer retraction.
#[derive(Serialize)]
struct Snapshot {
    ranges: Vec<HistoryRecord>,
    exposures: Vec<ExposureRecord>,
    last_advance: Option<(Position, Generation, Timestamp)>,
    regain_after_epoch: Option<rtk_labels::Epoch>,
}
fn history(exposures: Vec<ExposureRecord>) -> LabelHistory {
    rtk_codec::from_slice(
        &rtk_codec::to_vec(&Snapshot {
            ranges: vec![],
            exposures,
            last_advance: None,
            regain_after_epoch: None,
        })
        .unwrap(),
    )
    .unwrap()
}
proptest::proptest! {
    #[test]
    fn a_peers_snapshot_cannot_retract_a_known_exposure(id in proptest::array::uniform16(proptest::num::u8::ANY), at in 0u64..100_000) {
        let ledger=rtk_proto::LedgerId(id);
        let mark=ExposureRecord::Mark(ExposureMark{ledger,object:rtk_proto::DisclosedObject::Space,time:Timestamp::from_millis(at),possible:true});
        let local=history(vec![mark.clone()]);
        let claim=ExposureRecord::ConfirmedNotOccurred{ledger,at:Timestamp::from_millis(at.saturating_add(1))};
        let peer=history(vec![mark.clone(),claim.clone()]);
        let merged=local.merge_declared_snapshot(&peer).unwrap();
        proptest::prop_assert_eq!(merged.exposures(),&[mark.clone()]);
        let verified=history(vec![mark,claim]);
        let retained=verified.merge_declared_snapshot(&LabelHistory::new()).unwrap();
        proptest::prop_assert_eq!(retained.exposures(),verified.exposures());
    }
}
