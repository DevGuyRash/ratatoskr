//! What running programs decided about somebody's devices and controllers, decided again from the
//! inputs they recorded (PRD §15.4).
use rtk_env::TraceRecord;
use std::path::Path;

const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: rtk_proto::MAX_FRAME_LEN,
    max_depth: 48,
    max_seq_len: 65_536,
};

/// Every record of the programs that keep their state below `directory`, once they stopped.
pub fn recorded(directory: &Path) -> Vec<TraceRecord> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_symlink() {
            continue;
        }
        if path.is_dir() {
            found.extend(recorded(&path));
        } else if path.extension().is_some_and(|kind| kind == "jsonl")
            && (path.file_name().unwrap().to_str().unwrap()).contains("-decisions")
        {
            found.extend(rtk_env::read_json_lines(&path).unwrap());
        }
    }
    found
}

/// How many decisions of `machine` came out the same.
pub fn decided_again(records: &[TraceRecord], machine: &str) -> usize {
    let mut count = 0;
    for record in records.iter().filter(|record| record.machine == machine) {
        assert!(record.digest_matches());
        let decision = match machine {
            rtk_sdk::controller_trace::MACHINE => {
                rtk_sdk::controller_trace::replay(&record.input, LIMITS, record.at).unwrap()
            }
            rtk_broker::identity_trace::MACHINE => {
                rtk_broker::identity_trace::replay(&record.input, LIMITS, record.at).unwrap()
            }
            other => panic!("nothing here decides {other}"),
        };
        assert!(decision == record.decision, "{machine}, decision {count}");
        count += 1;
    }
    count
}
