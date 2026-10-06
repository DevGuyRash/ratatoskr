//! Trace sinks keep every record whole and in order, and a trace file reads back exactly,
//! with tampering detected.

use proptest::prelude::*;
use rtk_env::{
    JsonLinesSink, MemorySink, TraceReadError, TraceRecord, TraceSink, parse_line, read_json_lines,
};
use rtk_types::{HasOutcome, Outcome, Timestamp};
use std::io::Write;
use std::sync::Arc;

fn record(i: u32) -> TraceRecord {
    TraceRecord::new(
        "delivery.effect",
        i.to_be_bytes().to_vec(),
        vec![0xde, 0xc1, i as u8],
        Timestamp::from_millis(u64::from(i)),
    )
}

#[test]
fn a_record_carries_the_sha256_of_its_input() {
    let rec = TraceRecord::new("m", b"abc".to_vec(), vec![], Timestamp::UNIX_EPOCH);
    assert_eq!(
        data_encoding::HEXLOWER.encode(&rec.input_digest),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(rec.digest_matches());
}

#[test]
fn the_memory_sink_keeps_records_in_order() {
    let sink = MemorySink::new();
    let as_dyn: &dyn TraceSink = &sink;
    for i in 0..5 {
        as_dyn.record(record(i));
    }
    assert_eq!(sink.records(), (0..5).map(record).collect::<Vec<_>>());
    assert_eq!(sink.take().len(), 5);
    assert!(sink.records().is_empty());
}

#[test]
fn a_json_lines_trace_reads_back_exactly_across_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trace.jsonl");
    {
        let sink = JsonLinesSink::open(&path).unwrap();
        sink.record(record(0));
        sink.record(record(1));
        sink.check().unwrap();
    }
    let sink = JsonLinesSink::open(&path).unwrap();
    sink.record(record(2));
    sink.check().unwrap();

    assert_eq!(
        read_json_lines(&path).unwrap(),
        (0..3).map(record).collect::<Vec<_>>()
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 3);
    assert!(text.contains(r#""machine":"delivery.effect""#), "{text}");
}

#[test]
fn concurrent_records_are_written_as_whole_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trace.jsonl");
    let sink: Arc<dyn TraceSink> = Arc::new(JsonLinesSink::open(&path).unwrap());
    std::thread::scope(|scope| {
        for t in 0..4u32 {
            let sink = Arc::clone(&sink);
            scope.spawn(move || {
                for i in 0..50 {
                    sink.record(record(t * 1_000 + i));
                }
            });
        }
    });
    let mut read = read_json_lines(&path).unwrap();
    assert_eq!(read.len(), 200);
    read.sort_by_key(|r| r.at);
    let mut expected: Vec<_> = (0..4u32)
        .flat_map(|t| (0..50).map(move |i| record(t * 1_000 + i)))
        .collect();
    expected.sort_by_key(|r| r.at);
    assert_eq!(read, expected);
}

#[test]
fn tampered_and_malformed_lines_are_reported_with_their_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trace.jsonl");
    let mut tampered = record(7);
    tampered.input = vec![1, 2, 3];
    {
        let mut file = std::fs::File::create(&path).unwrap();
        writeln!(file, "{}", serde_json::to_string(&record(1)).unwrap()).unwrap();
        writeln!(file).unwrap();
        writeln!(file, "{}", serde_json::to_string(&tampered).unwrap()).unwrap();
    }
    let err = read_json_lines(&path).unwrap_err();
    assert!(
        matches!(err, TraceReadError::DigestMismatch { line: 3 }),
        "{err:?}"
    );
    assert_eq!(err.outcome(), Outcome::Malformed);

    let err = parse_line(r#"{"machine":"m","input":"zz"}"#, 9).unwrap_err();
    assert!(
        matches!(err, TraceReadError::Malformed { line: 9 }),
        "{err:?}"
    );

    let missing = read_json_lines(dir.path().join("absent.jsonl")).unwrap_err();
    assert!(matches!(missing, TraceReadError::Io(_)));
    assert_eq!(missing.outcome(), Outcome::Failed);
}

#[test]
fn a_write_failure_is_reported_by_check() {
    // /dev/full accepts the open and fails every write with ENOSPC.
    if let Ok(sink) = JsonLinesSink::open("/dev/full") {
        sink.record(record(0));
        assert!(sink.check().is_err());
    }
}

proptest! {
    #[test]
    fn records_round_trip_through_a_json_line(
        machine in "[a-z.]{1,20}",
        input in prop::collection::vec(any::<u8>(), 0..64),
        decision in prop::collection::vec(any::<u8>(), 0..64),
        at in any::<u64>(),
    ) {
        let rec = TraceRecord::new(machine, input, decision, Timestamp::from_millis(at));
        let line = serde_json::to_string(&rec).unwrap();
        prop_assert_eq!(parse_line(&line, 1).unwrap(), rec);
    }

    #[test]
    fn parsing_arbitrary_lines_never_panics(text in ".{0,200}") {
        let _ = parse_line(&text, 1);
    }
}
