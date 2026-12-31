//! Canonical acceptance-contract extension and legacy requests (PRD §8.4; spec 08).
use proptest::prelude::*;
use rtk_proto::RequestPayload;
use rtk_types::Timestamp;

#[derive(serde::Serialize)]
struct LegacyRequest<'a> {
    op: &'a str,
    #[serde(with = "serde_bytes")]
    args: &'a [u8],
    deadline: Timestamp,
}

#[test]
fn ordinary_requests_preserve_the_existing_signed_bytes() {
    let legacy = LegacyRequest {
        op: "send",
        args: b"arguments",
        deadline: Timestamp::from_millis(100),
    };
    let bytes = rtk_codec::to_vec(&legacy).unwrap();
    let mut request: RequestPayload = rtk_codec::from_slice(&bytes).unwrap();
    assert!(!request.independently_reproducible_evidence);
    assert_eq!(rtk_codec::to_vec(&request).unwrap(), bytes);
    request.independently_reproducible_evidence = true;
    let extended = rtk_codec::to_vec(&request).unwrap();
    assert_ne!(extended, bytes);
    assert_eq!(
        rtk_codec::from_slice::<RequestPayload>(&extended).unwrap(),
        request
    );
    #[derive(serde::Serialize)]
    struct EmptyExtension<'a> {
        op: &'a str,
        #[serde(with = "serde_bytes")]
        args: &'a [u8],
        deadline: Timestamp,
        independently_reproducible_evidence: bool,
    }
    let ambiguous = EmptyExtension {
        op: legacy.op,
        args: legacy.args,
        deadline: legacy.deadline,
        independently_reproducible_evidence: false,
    };
    assert!(
        rtk_codec::from_slice::<RequestPayload>(&rtk_codec::to_vec(&ambiguous).unwrap()).is_err()
    );
}

proptest! {
    #[test]
    fn untrusted_request_extensions_have_one_canonical_encoding(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        if let Ok(request) = rtk_codec::from_slice::<RequestPayload>(&bytes) {
            prop_assert_eq!(rtk_codec::to_vec(&request).unwrap(), bytes);
        }
    }

    #[test]
    fn contract_requests_round_trip(op in "[a-z.]{1,30}", args in prop::collection::vec(any::<u8>(), 0..1024), deadline in any::<u64>(), contract in any::<bool>()) {
        let request = RequestPayload { feedback_key: None, op, args, deadline: Timestamp::from_millis(deadline), independently_reproducible_evidence: contract };
        let bytes = rtk_codec::to_vec(&request).unwrap();
        prop_assert_eq!(rtk_codec::from_slice::<RequestPayload>(&bytes).unwrap(), request);
    }
}

#[test]
fn result_retry_counts_are_canonical_and_preserve_existing_outputs() {
    use rtk_proto::{ResultPayload, ResultStatus};
    use rtk_types::RequestId;

    #[derive(serde::Serialize)]
    struct LegacyResult {
        request: RequestId,
        status: ResultStatus,
        #[serde(with = "serde_bytes")]
        output: Vec<u8>,
    }
    let bytes = rtk_codec::to_vec(&LegacyResult {
        request: RequestId::from_bytes([1; 16]),
        status: ResultStatus::Completed,
        output: vec![11, 22],
    })
    .unwrap();
    let mut report: ResultPayload = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(report.possible_duplicates, 0);
    assert_eq!(rtk_codec::to_vec(&report).unwrap(), bytes);
    report.possible_duplicates = 2;
    let extended = rtk_codec::to_vec(&report).unwrap();
    let restored: ResultPayload = rtk_codec::from_slice(&extended).unwrap();
    assert_eq!(restored.possible_duplicates, 2);
    assert_eq!(restored.output, [11, 22]);
    let mut ambiguous = serde_json::to_value(report).unwrap();
    ambiguous["possible_duplicates"] = serde_json::json!(0);
    assert!(serde_json::from_value::<ResultPayload>(ambiguous).is_err());
}

#[test]
fn a_result_without_its_answer_is_completed_and_empty() {
    use rtk_proto::{ResultPayload, ResultStatus};
    let mut result = ResultPayload {
        request: rtk_types::RequestId::from_bytes([1; 16]),
        status: ResultStatus::Completed,
        possible_duplicates: 0,
        output_unavailable: true,
        output: Vec::new(),
    };
    let reads = |result: &ResultPayload| {
        rtk_codec::from_slice::<ResultPayload>(&rtk_codec::to_vec(result).unwrap()).ok()
    };
    assert_eq!(reads(&result).as_ref(), Some(&result));
    let mut ambiguous = serde_json::to_value(&result).unwrap();
    ambiguous["output_unavailable"] = serde_json::json!(false);
    assert!(serde_json::from_value::<ResultPayload>(ambiguous).is_err());
    result.output = vec![1];
    assert_eq!(reads(&result), None, "an answer that is there");
    result.output.clear();
    result.status = ResultStatus::Failed(rtk_types::Outcome::Failed);
    assert_eq!(reads(&result), None, "a failure has no answer to miss");
}

proptest! {
    #[test]
    fn result_payloads_reject_noncanonical_encodings(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        if let Ok(result) = rtk_codec::from_slice::<rtk_proto::ResultPayload>(&bytes) {
            prop_assert_eq!(rtk_codec::to_vec(&result).unwrap(), bytes);
        }
    }
}
