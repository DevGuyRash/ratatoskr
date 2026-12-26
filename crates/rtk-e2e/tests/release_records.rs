//! PRD §7.8, §25 A2. An existing installation follows the example shipper's desk.
#[path = "../examples/release-records.rs"]
mod release_records;

use rtk_env::Clock;
use rtk_kt::ReleaseChannel;
use rtkd_core::release::ReleaseRecord;

#[test]
fn refused_log_replacement_preserves_the_accepted_history() {
    let root = tempfile::tempdir().unwrap();
    let path = |name| root.path().join(name).to_str().unwrap().to_owned();
    let desk = path("desk");
    let out = path("out");
    let program = path("program");
    let bytes = b"release bytes";
    std::fs::write(&program, bytes).unwrap();
    release_records::run(&["trust", &desk, &out]).unwrap();
    let trust =
        rtk_codec::from_slice(&std::fs::read(path("out/release-trust.rce")).unwrap()).unwrap();
    let mut channel = ReleaseChannel::open(path("install.db"), trust).unwrap();
    let mut install = |version: &str| {
        release_records::run(&["sign", &desk, version, &program, "-", &out]).unwrap();
        let mut record: ReleaseRecord =
            rtk_codec::from_slice(&std::fs::read(path("out/release.rce")).unwrap()).unwrap();
        let now = rtk_env::SystemClock.now();
        for change in &record.trust_changes {
            channel.change_trust(change, now).unwrap();
        }
        if let Some(size) = channel.log_size().unwrap() {
            record.update.consistency_proof = record.consistency[&size].clone();
        }
        channel.accept(&record.update, bytes, now).unwrap();
        channel.log_size().unwrap()
    };
    assert_eq!(install("1"), Some(1));
    let replace = ["new-log", &desk, "release.example/second", &out];
    release_records::run(&replace).unwrap();
    assert_eq!(install("2"), Some(2));
    assert!(release_records::run(&replace).is_err());
    assert_eq!(install("3"), Some(3));
}
