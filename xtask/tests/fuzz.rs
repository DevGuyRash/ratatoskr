//! What a fuzzing campaign finds becomes an input of the ordinary parser test.
use std::fs;
use xtask::fuzz;

#[test]
fn a_finding_is_kept_once_under_its_digest_and_nothing_else_is() {
    let directory = tempfile::tempdir().unwrap();
    let corpus = directory.path().join("corpus");
    let found = directory.path().join("found");
    for (path, bytes) in [
        ("default/crashes/id:000000,sig:06", "crash"),
        ("default/crashes/README.txt", "how to reproduce"),
        ("default/hangs/id:000000,src:000001", "hang"),
        // A second fuzzer on the same target met the same input.
        ("second/crashes/id:000004,sig:06", "crash"),
        ("default/queue/id:000000,orig:0", "an ordinary input"),
    ] {
        let path = corpus.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    let kept = fuzz::keep(&corpus, &found).unwrap();
    assert_eq!(kept.len(), 2);
    assert_eq!(fs::read_dir(&found).unwrap().count(), 2);
    let mut contents: Vec<_> = kept.iter().map(|file| fs::read(file).unwrap()).collect();
    contents.sort();
    assert_eq!(contents, [b"crash".to_vec(), b"hang".to_vec()]);
}

#[test]
fn a_campaign_without_findings_leaves_no_directory() {
    let directory = tempfile::tempdir().unwrap();
    let corpus = directory.path().join("corpus");
    fs::create_dir_all(corpus.join("default/crashes")).unwrap();
    let found = directory.path().join("found");
    assert!(fuzz::keep(&corpus, &found).unwrap().is_empty());
    assert!(!found.exists());
}

#[test]
fn an_unknown_target_or_length_starts_nothing() {
    assert!(fuzz::run(Some("no-such-parser"), None).is_err());
    let known = fuzz::targets(&xtask::workspace::root()).unwrap();
    assert!(known.contains(&"link-box".to_owned()));
    for minutes in ["0", "-1", "many"] {
        assert!(fuzz::run(Some("link-box"), Some(minutes)).is_err());
    }
}
