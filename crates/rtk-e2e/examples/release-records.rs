//! Sign the release records a Linux system install needs (PRD §17.5, §20.1, §25 F2), as whoever
//! ships this build: the distribution artifact covering the exact `rtkd`, and, from a passing
//! `system_install` proof of the same bytes, the record that they earn SC-2.
//!
//! `release-records key KEYS` opens the release signer's key in the private directory `KEYS`,
//! making it the first time, and prints the public key an installation pins with
//! `--release-signer`. The key is stored as a daemon's are, bound to this machine.
//! `release-records sign KEYS RTKD PROOF OUTPUT-DIRECTORY` writes `distribution.rce` and
//! `conformance.rce`; `-` for the proof writes the distribution artifact alone.
use rtk_crypto::{
    FileKeyStore, KeyClass, KeyStore, MachineId, MachineKey, OsRng, SigningKey, Unlock,
};
use rtk_env::Clock;
use rtk_proto::Signed;
use rtk_sdk::installation::{BuildConformance, DistributionArtifact};
use rtk_types::DurationMs;
use std::path::Path;

type Failure = Box<dyn std::error::Error>;

/// How long an installer accepts the distribution artifact; an installed service keeps running.
const VALIDITY: DurationMs = DurationMs::from_days(365);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn signer(keys: &Path) -> Result<SigningKey, Failure> {
    const NAME: &str = "release-signer";
    rtk_ipc::ensure_secure_socket_dir(keys)?;
    let machine = MachineId::detect()?;
    let machine_key = MachineKey::load_or_create(&keys.join("machine.key"))?;
    let file = keys.join("keys.rce");
    let store = if file.exists() {
        FileKeyStore::open(&file, Unlock::MachineKey(&machine_key), &machine)?
    } else {
        FileKeyStore::create(
            &file,
            Unlock::MachineKey(&machine_key),
            Default::default(),
            &machine,
        )?
    };
    if let Some(key) = store.signing_key(NAME)? {
        return Ok(key);
    }
    let key = SigningKey::generate(&mut OsRng, KeyClass::ReleaseSigner);
    store.put_signing_key(NAME, &key)?;
    Ok(key)
}

fn sign(keys: &Path, rtkd: &Path, proof: &str, output: &Path) -> Result<(), Failure> {
    let key = signer(keys)?;
    let build = rtk_crypto::sha256(&std::fs::read(rtkd)?);
    let now = rtk_env::SystemClock.now();
    let conformance = if proof == "-" {
        None
    } else {
        let bytes = std::fs::read(proof)?;
        let proof: serde_json::Value = serde_json::from_slice(&bytes)?;
        let construction = proof["construction"]
            .as_str()
            .ok_or("the proof names no construction")?;
        if proof["passed"] != true || proof["build"] != hex(&build) {
            return Err("the proof did not pass, or is of another build".into());
        }
        Some(Signed::sign(
            BuildConformance {
                sha256: build,
                constructions: [construction.to_owned()].into(),
                proof: rtk_crypto::sha256(&bytes),
                issued_at: now,
            },
            &key,
        )?)
    };
    let distribution = Signed::sign(
        DistributionArtifact {
            executable: "rtkd".into(),
            sha256: build,
            not_before: now,
            expires: now.saturating_add(VALIDITY),
        },
        &key,
    )?;
    std::fs::create_dir_all(output)?;
    std::fs::write(
        output.join("distribution.rce"),
        rtk_codec::to_vec(&distribution)?,
    )?;
    if let Some(conformance) = conformance {
        std::fs::write(
            output.join("conformance.rce"),
            rtk_codec::to_vec(&conformance)?,
        )?;
    }
    Ok(())
}

/// Run one command and return what it prints.
pub fn run(args: &[&str]) -> Result<String, Failure> {
    match args {
        ["key", keys] => Ok(hex(&signer(keys.as_ref())?.verifying_key().to_bytes())),
        ["sign", keys, rtkd, proof, output] => {
            sign(keys.as_ref(), rtkd.as_ref(), proof, output.as_ref())?;
            Ok(format!("signed records are in {output}"))
        }
        _ => {
            Err("usage: release-records key KEYS | sign KEYS RTKD PROOF|- OUTPUT-DIRECTORY".into())
        }
    }
}

#[allow(dead_code)]
fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    println!(
        "{}",
        run(&args.iter().map(String::as_str).collect::<Vec<_>>())?
    );
    Ok(())
}
