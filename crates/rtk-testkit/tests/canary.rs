use std::io::{self, Read};

use proptest::prelude::*;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rtk_testkit::canary::{Canary, CanaryId, CanaryScanner, Encoding};
use rtk_types::HasOutcome;

#[test]
fn scans_stored_bytes_logs_and_outputs_without_disclosing_the_canary() {
    // Independent, hand-encoded vectors, including non-UTF8, URL punctuation and a space.
    let value = b"\xfb\xff A/?";
    let scanner = CanaryScanner::new([Canary::new(value.to_vec()).unwrap()]).unwrap();
    let sinks: &[(&[u8], Encoding)] = &[
        (b"\xfb\xff A/?", Encoding::Raw),
        (b"+/8gQS8/", Encoding::Base64),
        (b"-_8gQS8_", Encoding::Base64),
        (b"fbff20412f3f", Encoding::Hex),
        (b"FBfF20412F3f", Encoding::Hex),
        (b"%Fb%fF%20A%2f%3F", Encoding::Url),
        (b"%fb%ff+A%2F%3f", Encoding::Url),
        (b"%FB%FF%20%41%2F%3F", Encoding::Url),
    ];
    let dir = tempfile::tempdir().unwrap();
    for (index, (encoded, encoding)) in sinks.iter().enumerate() {
        let capture = [b"prefix\0".as_slice(), encoded, b"\0suffix"].concat();
        let path = dir.path().join(format!("sink-{index}"));
        std::fs::write(&path, &capture).unwrap();
        let found = scanner.scan_file(&path).unwrap();
        assert!(found.iter().any(|leak| leak.canary == CanaryId(0)
            && leak.encoding == *encoding
            && leak.offset == 7));
        assert_eq!(found, scanner.scan(&capture));
        assert!(scanner.scan(format!("{found:?}").as_bytes()).is_empty());
    }
    assert!(scanner.scan(b"secret-handle: withheld").is_empty());
    assert_eq!(
        scanner
            .scan_file(dir.path().join("missing"))
            .unwrap_err()
            .outcome()
            .to_string(),
        "target-unavailable"
    );
}

#[test]
fn seeded_canaries_replay_and_all_base64_padding_forms_are_found() {
    let first = Canary::generate(&mut ChaCha20Rng::from_seed([1; 32]));
    let second = Canary::generate(&mut ChaCha20Rng::from_seed([1; 32]));
    assert_eq!(first.value(), second.value());
    assert_eq!(first.value().len(), 32);
    let scanner = CanaryScanner::new([
        Canary::new(b"hello?".to_vec()).unwrap(),
        Canary::new(vec![251]).unwrap(),
    ])
    .unwrap();
    for value in [b"+w==".as_slice(), b"+w", b"-w==", b"-w"] {
        assert!(
            scanner
                .scan(value)
                .iter()
                .any(|leak| leak.canary == CanaryId(1) && leak.encoding == Encoding::Base64)
        );
    }
    assert!(
        matches!(Canary::new(Vec::new()), Err(error) if error.outcome().to_string() == "malformed")
    );
    assert!(CanaryScanner::new([]).is_err());
}

struct Pieces<'a> {
    bytes: &'a [u8],
    size: usize,
}
impl Read for Pieces<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.bytes.len().min(self.size).min(buffer.len());
        buffer[..count].copy_from_slice(&self.bytes[..count]);
        self.bytes = &self.bytes[count..];
        Ok(count)
    }
}

#[test]
fn reader_failure_cannot_pass_as_a_clean_scan() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("private capture data"))
        }
    }
    let scanner = CanaryScanner::new([Canary::new(b"canary".to_vec()).unwrap()]).unwrap();
    assert_eq!(
        scanner.scan_reader(Broken).unwrap_err().to_string(),
        "could not read canary scan input"
    );
}

proptest! {
    #[test]
    fn stream_boundaries_neither_hide_nor_duplicate_matches(value in prop::collection::vec(any::<u8>(), 1..80), prefix in prop::collection::vec(any::<u8>(), 0..80), size in 1_usize..100) {
        let scanner = CanaryScanner::new([Canary::new(value.clone()).unwrap()]).unwrap();
        let encoded = data_encoding::BASE64.encode(&value);
        let bytes = [prefix.as_slice(), &value, encoded.as_bytes(), &value].concat();
        let direct = scanner.scan(&bytes);
        prop_assert!(direct.iter().any(|leak| leak.offset == prefix.len() as u64 && leak.encoding == Encoding::Raw));
        prop_assert_eq!(scanner.scan_reader(Pieces { bytes: &bytes, size }).unwrap(), direct);
    }
}
