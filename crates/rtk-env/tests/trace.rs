//! Trace sinks keep every record whole and in order, and a trace file reads back exactly,
//! with tampering detected.

use proptest::prelude::*;
use rtk_env::{
    JsonLinesSink, MemorySink, TraceError, TraceRecord, TraceSink, parse_line, read_json_lines,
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
        matches!(err, TraceError::DigestMismatch { line: 3 }),
        "{err:?}"
    );
    assert_eq!(err.outcome(), Outcome::Malformed);

    let err = parse_line(r#"{"machine":"m","input":"zz"}"#, 9).unwrap_err();
    assert!(matches!(err, TraceError::Malformed { line: 9 }), "{err:?}");

    let missing = read_json_lines(dir.path().join("absent.jsonl")).unwrap_err();
    assert!(matches!(missing, TraceError::Io(_)));
    assert_eq!(missing.outcome(), Outcome::Failed);
}

#[test]
fn a_write_failure_is_reported_by_check() {
    // /dev/full accepts the open and fails every write with ENOSPC.
    if let Ok(sink) = JsonLinesSink::open("/dev/full") {
        sink.record(record(0));
        let err = sink.check().unwrap_err();
        assert!(matches!(err, TraceError::Io(_)), "{err:?}");
        assert_eq!(err.outcome(), Outcome::Failed);
    }
}

#[test]
fn an_unopenable_trace_file_is_a_typed_failure() {
    let dir = tempfile::tempdir().unwrap();
    let err = JsonLinesSink::open(dir.path()).unwrap_err();
    assert!(matches!(err, TraceError::Io(_)), "{err:?}");
    assert_eq!(err.outcome(), Outcome::Failed);
}

/// Writes `record(0)` whole followed by the first half of `record(1)`, as a process killed
/// mid-write leaves it.
fn write_cut_off_trace(path: &std::path::Path) {
    let whole = serde_json::to_string(&record(0)).unwrap();
    let cut = serde_json::to_string(&record(1)).unwrap();
    std::fs::write(path, format!("{whole}\n{}", &cut[..cut.len() / 2])).unwrap();
}

#[test]
fn reopening_after_a_cut_off_record_keeps_new_records_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trace.jsonl");
    write_cut_off_trace(&path);

    let sink = JsonLinesSink::open(&path).unwrap();
    sink.record(record(2));
    sink.check().unwrap();

    // The cut-off record is reported where it is, not merged into the next record.
    let err = read_json_lines(&path).unwrap_err();
    assert!(matches!(err, TraceError::Malformed { line: 2 }), "{err:?}");
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(parse_line(lines[0], 1).unwrap(), record(0));
    assert_eq!(parse_line(lines[2], 3).unwrap(), record(2));
}

/// A real partial write: a child process with a file-size limit (and `SIGXFSZ` ignored)
/// gets a short write and then `EFBIG` part-way through one record.
#[cfg(unix)]
#[test]
fn a_partial_write_stops_the_sink_and_the_next_open_isolates_it() {
    const CHILD: &str = "RTK_ENV_TRACE_CHILD";
    if let Ok(path) = std::env::var(CHILD) {
        let sink = JsonLinesSink::open(&path).unwrap();
        // About 16 KiB of JSON: well past a limit of two 512- or 1024-byte blocks.
        sink.record(TraceRecord::new(
            "m",
            vec![7; 8 * 1024],
            vec![],
            Timestamp::UNIX_EPOCH,
        ));
        assert!(sink.check().is_err(), "the cut-off write is reported");
        sink.record(record(1));
        assert!(sink.check().is_err());
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trace.jsonl");
    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new("sh")
        .args(["-c", r#"trap '' XFSZ; ulimit -f 2 && exec "$0" "$@""#])
        .arg(exe)
        .args([
            "--exact",
            "a_partial_write_stops_the_sink_and_the_next_open_isolates_it",
            "--test-threads=1",
        ])
        .env(CHILD, &path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    let cut = std::fs::read(&path).unwrap();
    assert!(
        !cut.is_empty() && cut.len() < 8 * 1024,
        "{} bytes",
        cut.len()
    );
    assert_ne!(cut.last(), Some(&b'\n'), "the record was cut off");

    let sink = JsonLinesSink::open(&path).unwrap();
    sink.record(record(2));
    sink.check().unwrap();
    let err = read_json_lines(&path).unwrap_err();
    assert!(matches!(err, TraceError::Malformed { line: 1 }), "{err:?}");
    let text = std::fs::read_to_string(&path).unwrap();
    let last = text.lines().last().unwrap();
    assert_eq!(parse_line(last, 2).unwrap(), record(2));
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

#[test]
fn restarted_runs_keep_each_earlier_trace_intact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wake.jsonl");
    for index in 0..3 {
        let sink =
            JsonLinesSink::create_run(&path, |candidate| std::fs::File::create_new(candidate))
                .unwrap();
        sink.record(record(index));
        sink.check().unwrap();
    }
    for (index, name) in ["wake.jsonl", "wake.1.jsonl", "wake.2.jsonl"]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            read_json_lines(dir.path().join(name)).unwrap(),
            [record(index as u32)]
        );
    }
}
