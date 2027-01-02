//! What a server derives from its private files, which its library hands to nobody. A test needs it
//! to play a server, or whoever copied the files of one.

use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use std::path::Path;

fn derived(file: &Path, label: &str) -> [u8; 32] {
    let file = std::fs::read(file).unwrap();
    // A changed file starts with its mark. The seed follows.
    let seed = file.strip_prefix(b"RTK-BROKER-2").unwrap_or(&file);
    let mut derived = [0; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &seed[..32],
        format!("ratatoskr.broker.{label}").as_bytes(),
        &mut derived,
    )
    .unwrap();
    derived
}

/// The key that the server with its files in `dir` signs with.
pub fn signer(dir: &Path) -> SigningKey {
    let seed = derived(&dir.join("broker.seed"), "signing");
    SigningKey::generate(&mut SeededRng::from_seed(seed), KeyClass::Broker)
}

/// The seed of the key of its log, which the nodes of a cluster share.
pub fn log_seed(dir: &Path) -> [u8; 32] {
    let shared = dir.join("cluster.seed");
    let own = dir.join("broker.seed");
    derived(if shared.exists() { &shared } else { &own }, "kt-log")
}
