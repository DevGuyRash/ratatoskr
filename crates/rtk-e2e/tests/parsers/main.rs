//! Every parser of untrusted input that can be reached through a public entry, one target each
//! (PRD §22.2, §22.8; `docs/FUZZING.md` lists them with the parsers behind them).
//!
//! Without arguments this is an ordinary test: each target reads its seeds, everything a fuzzer
//! ever found (`found/<target>/`), and damaged and random inputs from a fixed generator.
//! `parsers run <target>` reads one input from standard input and aborts when the parser panics,
//! which is how `cargo xtask fuzz <target>` drives it with coverage feedback. `parsers seeds
//! <target> <directory>` writes the inputs a campaign starts from.
#![forbid(unsafe_code)]

mod custody;
mod edges;
mod links;
mod trust;
mod wire;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// One entry through which bytes from outside arrive.
pub struct Target {
    pub name: &'static str,
    /// Inputs its parsers accept or nearly accept. A fuzzer starts from them.
    pub seeds: fn() -> Vec<Vec<u8>>,
    pub run: fn(&[u8]),
}

/// The largest input a run makes or takes. Every parser's own limit is tested where it lives.
const MAX_INPUT: usize = 64 * 1024;
/// Damaged copies of each seed, and random inputs, in one ordinary run.
const DAMAGED: usize = 48;
const RANDOM: usize = 48;

/// A panic on another thread, where the caller of a parser sees only an error.
static ELSEWHERE: AtomicBool = AtomicBool::new(false);

fn targets() -> Vec<Target> {
    [
        wire::targets(),
        links::targets(),
        edges::targets(),
        custody::targets(),
        trust::targets(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let main_thread = std::thread::current().id();
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        if std::thread::current().id() != main_thread {
            ELSEWHERE.store(true, Ordering::SeqCst);
        }
        report(panic);
    }));
    match args[..] {
        ["run", name] => {
            let mut input = Vec::new();
            std::io::stdin()
                .take(MAX_INPUT as u64)
                .read_to_end(&mut input)
                .unwrap();
            if !survives(&named(name), &input) {
                // A fuzzer recognizes a finding by the signal.
                std::process::abort();
            }
        }
        ["seeds", name, directory] => {
            for (index, seed) in inputs(&named(name)).iter().enumerate() {
                std::fs::write(Path::new(directory).join(index.to_string()), seed).unwrap();
            }
        }
        _ if args.contains(&"--list") => println!("every_parser_survives_untrusted_input: test"),
        _ => {
            every_parser_survives_untrusted_input();
            the_list_names_every_target();
            println!("test every_parser_survives_untrusted_input ... ok");
        }
    }
}

fn named(name: &str) -> Target {
    targets()
        .into_iter()
        .find(|target| target.name == name)
        .unwrap_or_else(|| panic!("no parser target {name}"))
}

/// Whether the parser came back, with a value or a refusal.
fn survives(target: &Target, input: &[u8]) -> bool {
    catch_unwind(AssertUnwindSafe(|| (target.run)(input))).is_ok()
        && !ELSEWHERE.swap(false, Ordering::SeqCst)
}

fn found(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/parsers/found")
        .join(target)
}

/// The seeds and what earlier campaigns found.
fn inputs(target: &Target) -> Vec<Vec<u8>> {
    let mut inputs = (target.seeds)();
    if let Ok(files) = std::fs::read_dir(found(target.name)) {
        let mut files: Vec<_> = files.map(|file| file.unwrap().path()).collect();
        files.sort();
        inputs.extend(files.iter().map(|file| std::fs::read(file).unwrap()));
    }
    inputs
}

fn every_parser_survives_untrusted_input() {
    let mut failed = Vec::new();
    for target in targets() {
        let seeds = inputs(&target);
        assert!(!seeds.is_empty(), "{} has no seed", target.name);
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let damaged: Vec<_> = seeds
            .iter()
            .flat_map(|seed| {
                (0..DAMAGED)
                    .map(|_| damage(&mut rng, seed))
                    .collect::<Vec<_>>()
            })
            .collect();
        let random = (0..RANDOM).map(|_| {
            let mut bytes = vec![0; below(&mut rng, 2048)];
            rng.fill_bytes(&mut bytes);
            bytes
        });
        let random: Vec<_> = random.collect();
        for input in seeds.iter().chain(&damaged).chain(&random) {
            if !survives(&target, input) {
                eprintln!(
                    "{}: the parser panicked on {}",
                    target.name,
                    data_encoding::HEXLOWER.encode(input)
                );
                failed.push(target.name);
                break;
            }
        }
    }
    assert!(failed.is_empty(), "parsers that panicked: {failed:?}");
}

/// The document says which parser each target reaches, so a target it doesn't name, or a name
/// without a target, is a mistake in one of them.
fn the_list_names_every_target() {
    let text = include_str!("../../../../docs/FUZZING.md");
    let mut listed: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split_once('`'))
        .map(|(name, _)| name)
        .collect();
    let mut known: Vec<_> = targets().iter().map(|target| target.name).collect();
    listed.sort_unstable();
    known.sort_unstable();
    assert_eq!(listed, known, "docs/FUZZING.md and the targets differ");
}

fn below(rng: &mut ChaCha20Rng, end: usize) -> usize {
    rng.next_u32() as usize % end.max(1)
}

/// One to four changes of the kinds that get past a length check: another byte, a cut, a
/// repeated stretch, inserted bytes, a number at its limit.
fn damage(rng: &mut ChaCha20Rng, seed: &[u8]) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    for _ in 0..=below(rng, 4) {
        let at = below(rng, bytes.len());
        match below(rng, 5) {
            0 if !bytes.is_empty() => bytes[at] = rng.next_u32() as u8,
            1 => bytes.truncate(at),
            2 if !bytes.is_empty() => {
                let end = (at + 1 + below(rng, 64)).min(bytes.len());
                let stretch = bytes[at..end].to_vec();
                bytes.splice(at..at, stretch);
            }
            3 => {
                let mut more = vec![0; 1 + below(rng, 16)];
                rng.fill_bytes(&mut more);
                bytes.splice(at..at, more);
            }
            _ => {
                let limit = [0xff, 0x7f, 0x80, 0x00][below(rng, 4)];
                let end = (at + 8).min(bytes.len());
                bytes[at..end].fill(limit);
            }
        }
    }
    bytes.truncate(MAX_INPUT);
    bytes
}

/// The first byte of an input chooses among `count` parsers of the same input.
pub fn choice(input: &[u8], count: usize) -> (usize, &[u8]) {
    match input.split_first() {
        Some((first, rest)) => (usize::from(*first) % count, rest),
        None => (0, input),
    }
}

/// Header lines, an empty line and a body, as a peer sends them.
pub fn message(input: &[u8]) -> (http::HeaderMap, Vec<u8>) {
    let end = input.windows(2).position(|pair| pair == b"\n\n");
    let (head, body) = match end {
        Some(end) => (&input[..end], &input[end + 2..]),
        None => (input, &[][..]),
    };
    let mut headers = http::HeaderMap::new();
    for line in head.split(|byte| *byte == b'\n').take(64) {
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(&line[..colon]),
            http::HeaderValue::from_bytes(line[colon + 1..].trim_ascii()),
        ) {
            headers.append(name, value);
        }
    }
    (headers, body.to_vec())
}

/// Run a parser that is asynchronous only because it may ask a custodian or a worker.
pub fn wait<T>(future: impl Future<Output = T>) -> T {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        })
        .block_on(future)
}

/// One set of worker threads for every target that verifies signatures.
pub fn pool() -> &'static rtk_crypto::ComputePool {
    static POOL: std::sync::OnceLock<rtk_crypto::ComputePool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap()
    })
}
