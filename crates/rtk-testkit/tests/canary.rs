use std::io::{self, Read};

use proptest::prelude::*;
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{CryptoRng, RngCore, SeedableRng},
};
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
        (b"\x18\xfb\x18\xff\x18 \x18A\x18/\x18?", Encoding::Numbers),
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
fn small_and_expanded_integers_in_one_byte_sequence() {
    let scanner = CanaryScanner::new([Canary::new(vec![0, 23, 24, 255, 1]).unwrap()]).unwrap();
    let hits = scanner.scan(&[0x85, 0, 23, 0x18, 24, 0x18, 255, 1]);
    assert!(
        hits.iter()
            .any(|hit| hit.encoding == Encoding::Numbers && hit.offset == 1)
    );
}

/// Draws the bytes it was given, one after another.
struct Scripted(std::vec::IntoIter<u8>);

impl RngCore for Scripted {
    fn next_u32(&mut self) -> u32 {
        rand_chacha::rand_core::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_chacha::rand_core::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, to: &mut [u8]) {
        to.fill_with(|| self.0.next().unwrap());
    }
    fn try_fill_bytes(&mut self, to: &mut [u8]) -> Result<(), rand_chacha::rand_core::Error> {
        self.fill_bytes(to);
        Ok(())
    }
}

impl CryptoRng for Scripted {}

#[test]
fn a_value_that_counts_up_or_down_is_drawn_again() {
    let plain = [0x5a; 32];
    let with = |run: [u8; 4]| {
        let mut value = plain;
        value[7..11].copy_from_slice(&run);
        value
    };
    // `1abcdef1`, `54321` with a zero after it, and one that only comes close.
    let refused = [
        with([0x1a, 0xbc, 0xde, 0xf1]),
        with([0x54, 0x32, 0x10, 0x5a]),
    ];
    let close = with([0x1a, 0xbc, 0xde, 0x01]);
    let drawn = [refused[0], refused[1], close].concat();
    let canary = Canary::generate(&mut Scripted(drawn.into_iter()));
    let expected: String = close.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(canary.value(), expected.as_bytes());
}

#[test]
fn seeded_canaries_replay_and_all_base64_padding_forms_are_found() {
    let first = Canary::generate(&mut ChaCha20Rng::from_seed([1; 32]));
    let second = Canary::generate(&mut ChaCha20Rng::from_seed([1; 32]));
    assert_eq!(first.value(), second.value());
    assert_eq!(first.value().len(), 64);
    assert!(first.value().iter().all(u8::is_ascii_hexdigit));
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

#[test]
fn embedded_base64_is_found_at_every_byte_alignment() {
    let prefixes = [b"".as_slice(), b"x", b"xy", b"user:", b"Bearer "];
    let suffixes = [b"".as_slice(), b"z", b"\n", b"zz"];
    for length in [12, 32, 36] {
        let value: Vec<u8> = (0..length).map(|byte| (byte * 37 + 11) as u8).collect();
        let scanner = CanaryScanner::new([Canary::new(value.clone()).unwrap()]).unwrap();
        for prefix in prefixes {
            for suffix in suffixes {
                let source = [prefix, value.as_slice(), suffix].concat();
                for encoder in [
                    data_encoding::BASE64,
                    data_encoding::BASE64_NOPAD,
                    data_encoding::BASE64URL,
                    data_encoding::BASE64URL_NOPAD,
                ] {
                    let encoded = encoder.encode(&source);
                    assert!(
                        scanner
                            .scan(encoded.as_bytes())
                            .iter()
                            .any(|leak| leak.canary == CanaryId(0)
                                && leak.encoding == Encoding::Base64),
                        "embedded base64 alignment was missed for prefix length {} and suffix length {}",
                        prefix.len(),
                        suffix.len()
                    );
                }
            }
        }
    }
}

struct Pieces<'a> {
    bytes: &'a [u8],
    size: usize,
}

#[test]
fn matches_the_shared_harness_reference_vectors() {
    // Python stdlib base64/urllib reference outputs; also consumed by rtk-harness.
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("canary-vectors.json")).unwrap();
    for case in cases {
        let value = data_encoding::HEXLOWER
            .decode(case["value_hex"].as_str().unwrap().as_bytes())
            .unwrap();
        let scanner = CanaryScanner::new([Canary::new(value).unwrap()]).unwrap();
        for capture in case["captures"].as_array().unwrap() {
            let bytes = data_encoding::HEXLOWER
                .decode(capture["hex"].as_str().unwrap().as_bytes())
                .unwrap();
            assert!(
                !scanner.scan(&bytes).is_empty(),
                "reference {} capture was missed",
                capture["encoding"]
            );
            assert_eq!(
                scanner
                    .scan_reader(Pieces {
                        bytes: &bytes,
                        size: 1
                    })
                    .unwrap(),
                scanner.scan(&bytes)
            );
        }
        assert!(scanner.scan(b"only a secret handle is captured").is_empty());
    }
}

#[test]
fn directory_scans_include_nested_storage_and_wal_without_joining_files() {
    let scanner = CanaryScanner::new([Canary::new(b"planted-canary".to_vec()).unwrap()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("base");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(dir.path().join("db.sqlite"), b"planted-").unwrap();
    std::fs::write(dir.path().join("db.sqlite-wal"), b"canary").unwrap();
    assert!(scanner.scan_dir(dir.path()).unwrap().is_empty());
    let wal = nested.join("db.sqlite-wal");
    std::fs::write(&wal, b"prefix:planted-canary").unwrap();
    let found = scanner.scan_dir(dir.path()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, wal);
    assert_eq!(found[0].1.offset, 7);
    assert_eq!(found[0].1.encoding, Encoding::Raw);
    assert!(scanner.scan_dir(dir.path().join("missing")).is_err());
    assert!(scanner.scan_dir(&found[0].0).is_err());
}

#[cfg(unix)]
#[test]
fn directory_scans_fail_closed_on_unreadable_entries_and_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let scanner = CanaryScanner::new([Canary::new(b"planted-canary".to_vec()).unwrap()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("unreadable");
    std::fs::write(&file, b"planted-canary").unwrap();
    for path in [&file, dir.path()] {
        let permissions = std::fs::metadata(path).unwrap().permissions();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = if path == dir.path() {
            std::fs::read_dir(path).is_ok() && std::fs::File::open(&file).is_ok()
        } else {
            std::fs::File::open(path).is_ok()
        };
        let result = scanner.scan_dir(dir.path());
        std::fs::set_permissions(path, permissions).unwrap();
        if readable {
            assert_eq!(result.unwrap().len(), 1);
            continue;
        }
        assert_eq!(
            result.unwrap_err().outcome().to_string(),
            "target-unavailable"
        );
    }
    symlink(dir.path().join("missing"), dir.path().join("dangling")).unwrap();
    assert!(scanner.scan_dir(dir.path()).is_err());
    std::fs::remove_file(dir.path().join("dangling")).unwrap();
    symlink(dir.path(), dir.path().join("cycle")).unwrap();
    assert!(scanner.scan_dir(dir.path()).is_err());
}

#[test]
fn url_encodings_can_mix_literal_percent_and_form_bytes_across_reads() {
    let scanner = CanaryScanner::new([Canary::new(b"A*~ Z+".to_vec()).unwrap()]).unwrap();
    for encoded in [
        b"A*%7E+Z%2B".as_slice(),
        b"%41*~%20Z%2b",
        b"%41%2a%7e%20%5a%2b",
    ] {
        let leaks = scanner.scan(encoded);
        assert!(
            leaks
                .iter()
                .any(|leak| leak.offset == 0 && leak.encoding == Encoding::Url)
        );
        for size in 1..encoded.len() {
            assert_eq!(
                scanner
                    .scan_reader(Pieces {
                        bytes: encoded,
                        size
                    })
                    .unwrap(),
                leaks
            );
        }
    }
    for malformed in [b"%".as_slice(), b"%4", b"%4z", b"%ff"] {
        assert!(scanner.scan(malformed).is_empty());
    }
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

    #[test]
    fn mixed_url_spellings_are_found_without_panics(value in prop::collection::vec(any::<u8>(), 1..80), size in 1_usize..100) {
        let scanner = CanaryScanner::new([Canary::new(value.clone()).unwrap()]).unwrap();
        let encoded: String = value.iter().enumerate().map(|(index, byte)| {
            if index % 2 == 0 && byte.is_ascii_alphanumeric() { char::from(*byte).to_string() }
            else if *byte == b' ' { "+".to_owned() }
            else { format!("%{byte:02x}") }
        }).collect();
        let leaks = scanner.scan(encoded.as_bytes());
        prop_assert!(leaks.iter().any(|leak| leak.offset == 0));
        prop_assert_eq!(scanner.scan_reader(Pieces {bytes: encoded.as_bytes(), size}).unwrap(), leaks);
    }
}

#[test]
fn padded_and_interior_patterns_report_each_match_once_per_canary() {
    let scanner = CanaryScanner::new([
        Canary::new(b"abcdefg".to_vec()).unwrap(),
        Canary::new(b"abcdefg".to_vec()).unwrap(),
    ])
    .unwrap();
    let bytes = b"YWJjZGVmZw== YWJjZGVmZw==";
    let found = scanner.scan(bytes);
    assert_eq!(
        found
            .iter()
            .map(|leak| (leak.offset, leak.canary.0, leak.encoding))
            .collect::<Vec<_>>(),
        [
            (0, 0, Encoding::Base64),
            (0, 1, Encoding::Base64),
            (13, 0, Encoding::Base64),
            (13, 1, Encoding::Base64)
        ]
    );
    assert_eq!(
        scanner.scan_reader(Pieces { bytes, size: 1 }).unwrap(),
        found
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("capture"), bytes).unwrap();
    assert_eq!(
        scanner
            .scan_dir(dir.path())
            .unwrap()
            .into_iter()
            .map(|(_, leak)| leak)
            .collect::<Vec<_>>(),
        found
    );
}
