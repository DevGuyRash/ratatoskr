//! Make the release records a Linux system install verifies (PRD §7.8, §17.5, §20.1, §25 F2), as
//! whoever ships this build: the release under a threshold of signers and in a witnessed log,
//! and, from a passing `system_install` proof of the same bytes, the record that they earn SC-2.
//!
//! One private directory, the desk, holds every key here: two signers who must both sign, the
//! log and two witnesses. That fits a lab or an operator who ships to their own machines. A public
//! release keeps those parties apart with `rtkd release`; its records have the same form.
//!
//! `release-records trust DESK OUTPUT` writes `release-trust.rce`, which an installation pins with
//! `--release-trust`. `release-records sign DESK VERSION RTKD PROOF OUTPUT [CELL-INIT]` writes
//! `release.rce` and `conformance.rce`; `-` for the proof writes the release alone.
//! `release-records downgrade DESK FROM VERSION RTKD OUTPUT` lets an installation of version FROM
//! go back to VERSION. `release-records new-log DESK ORIGIN OUTPUT` gives the desk another log and
//! log key, as after a theft, and writes the `release-trust.rce` that names it. Every record signed
//! afterwards brings installations to it.
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::Clock;
use rtk_kt::{
    CheckpointNote, Cosignature, DowngradeStatement, IndependenceStatement, MemoryStore, NoteRole,
    RecordLog, ReleaseArtifact, ReleaseLogLeaf, ReleaseSignerSet, ReleaseTrust, ReleaseUpdate,
    TransparencySigningKey, TrustChange, WitnessPolicy, WitnessRecord, sign_downgrade,
    sign_release, sign_trust_change,
};
use rtk_sdk::installation::{BuildConformance, ConformanceRecord, sign_conformance};
use rtk_types::DurationMs;
use rtkd_core::release::ReleaseRecord;
use std::path::{Path, PathBuf};

type Failure = Box<dyn std::error::Error>;

const ORIGIN: &str = "release.ratatoskr.invalid/log";
const LOG: &str = "release-log";

// A single publication point for the log and the evidence needed to follow it.
#[derive(serde::Serialize, serde::Deserialize)]
struct History {
    origin: Option<String>,
    leaves: Vec<Vec<u8>>,
    changes: Vec<TrustChange>,
}

/// The keys and the log of one shipper.
pub struct Desk {
    directory: PathBuf,
    seed: zeroize::Zeroizing<[u8; 32]>,
}

impl Desk {
    /// Open the desk in the private directory `directory`, making it the first time.
    pub fn open(directory: &Path) -> Result<Self, Failure> {
        rtk_ipc::ensure_secure_socket_dir(directory)?;
        let path = directory.join("seed");
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        if path.exists() {
            seed.copy_from_slice(&zeroize::Zeroizing::new(std::fs::read(&path)?));
        } else {
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
            let mut file = rtk_crypto::private_fs::create(&path)?;
            std::io::Write::write_all(&mut file, &*seed)?;
            file.sync_all()?;
        }
        Ok(Self {
            directory: directory.to_owned(),
            seed,
        })
    }

    fn derived(&self, name: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, Failure> {
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        rtk_crypto::hkdf_sha256(b"release-desk", &*self.seed, name.as_bytes(), &mut *seed)?;
        Ok(seed)
    }

    /// The two release signers, both of whom a release needs.
    pub fn signers(&self) -> Result<[SigningKey; 2], Failure> {
        let key = |name| -> Result<_, Failure> {
            Ok(SigningKey::generate(
                &mut SeededRng::from_seed(*self.derived(name)?),
                KeyClass::ReleaseSigner,
            ))
        };
        Ok([key("signer-1")?, key("signer-2")?])
    }

    fn note(&self, name: &str, role: NoteRole) -> Result<TransparencySigningKey, Failure> {
        Ok(TransparencySigningKey::from_seed(
            name,
            role,
            &*self.derived(name)?,
        )?)
    }

    fn history(&self) -> Result<History, Failure> {
        let read = |name: &str| match std::fs::read(self.directory.join(name)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        };
        if let Some(bytes) = read("history.rce")? {
            return Ok(rtk_codec::from_slice(&bytes)?);
        }
        // A desk from before the single-file format. Leave it intact until publication.
        Ok(History {
            origin: read("origin")?.map(String::from_utf8).transpose()?,
            leaves: read("log.rce")?
                .as_deref()
                .map(rtk_codec::from_slice)
                .transpose()?
                .unwrap_or_default(),
            changes: read("trust-changes.rce")?
                .as_deref()
                .map(rtk_codec::from_slice)
                .transpose()?
                .unwrap_or_default(),
        })
    }

    fn publish(&self, history: &History) -> Result<(), Failure> {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(&rtk_codec::to_vec(history)?)?;
        file.as_file().sync_all()?;
        file.persist(self.directory.join("history.rce"))?;
        rtk_crypto::private_fs::sync_directory(&self.directory)?;
        Ok(())
    }

    fn log_key(&self, origin: Option<&str>) -> Result<TransparencySigningKey, Failure> {
        self.note(origin.unwrap_or(LOG), NoteRole::Log)
    }

    /// The head of `log` as both witnesses see it.
    fn witnessed(
        &self,
        key: &TransparencySigningKey,
        log: &RecordLog<MemoryStore>,
    ) -> Result<CheckpointNote, Failure> {
        let now = rtk_env::SystemClock.now();
        let mut checkpoint = log.checkpoint(key)?;
        for name in ["release-w1", "release-w2"] {
            let key = self.note(name, NoteRole::Witness)?;
            let signature =
                Cosignature::sign(&key, &checkpoint, now)?.to_note_signature(&key.public_key());
            checkpoint = checkpoint.with_signature(signature)?;
        }
        Ok(checkpoint)
    }

    /// Give up the log and its key, and go on in the new log `origin`.
    pub fn replace_log(&self, origin: &str) -> Result<(), Failure> {
        let mut history = self.history()?;
        let previous = self.trust_for(history.origin.as_deref())?;
        let next = self.trust_for(Some(origin))?;
        if history.changes.iter().any(|change| change.previous == next) {
            return Err("cannot return to a retired release trust".into());
        }
        let leaf = TrustChange::leaf(&previous, &next)?;
        history.leaves = vec![leaf.clone()];
        let mut log = RecordLog::open(origin.into(), MemoryStore::new())?;
        let log_index = log.append(leaf)?;
        let change = TrustChange {
            reviews: vec![],
            signatures: self
                .signers()?
                .iter()
                .map(|key| sign_trust_change(key, &previous, &next))
                .collect::<Result<_, _>>()?,
            log_index,
            inclusion_proof: log.inclusion(log_index)?,
            checkpoint: self.witnessed(&self.log_key(Some(origin))?, &log)?,
            previous,
            next,
        };
        change.verify(&change.previous.signers, rtk_env::SystemClock.now())?;
        history.changes.push(change);
        history.origin = Some(origin.to_owned());
        self.publish(&history)
    }

    fn witness(&self, name: &str) -> Result<WitnessRecord, Failure> {
        let declaration = SigningKey::generate(
            &mut SeededRng::from_seed(*self.derived(&format!("{name}-declaration"))?),
            KeyClass::Witness,
        );
        Ok(WitnessRecord {
            name: name.into(),
            public_key: self.note(name, NoteRole::Witness)?.public_key(),
            declared_operator: format!("{name} operator"),
            declared_infrastructure: format!("{name} infrastructure"),
            cosigning_endpoint: format!("https://{name}.invalid"),
            independence: independence(name),
            declaration_key: declaration.verifying_key(),
            declaration_signature: None,
        }
        .sign_declaration(&declaration)?)
    }

    /// What an installation pins.
    pub fn trust(&self) -> Result<ReleaseTrust, Failure> {
        self.trust_for(self.history()?.origin.as_deref())
    }

    fn trust_for(&self, origin: Option<&str>) -> Result<ReleaseTrust, Failure> {
        let log_key = self.log_key(origin)?;
        Ok(ReleaseTrust {
            signers: ReleaseSignerSet::new(
                self.signers()?
                    .iter()
                    .map(SigningKey::verifying_key)
                    .collect(),
                2,
            )?,
            witnesses: WitnessPolicy::new(
                2,
                vec![self.witness("release-w1")?, self.witness("release-w2")?],
                independence("release host"),
            )?,
            origin: origin.unwrap_or(ORIGIN).to_owned(),
            log_key: log_key.public_key(),
            max_staleness: DurationMs::from_hours(1),
        })
    }

    /// Release `bytes` as `version`, signed by `signers`, or by both of them; `from` names the
    /// later version an installation may go back from.
    pub fn release(
        &self,
        version: u64,
        bytes: &[u8],
        from: Option<u64>,
        signers: Option<&[SigningKey]>,
    ) -> Result<ReleaseRecord, Failure> {
        let both = self.signers()?;
        let signers = signers.unwrap_or(&both);
        let now = rtk_env::SystemClock.now();
        let artifact = ReleaseArtifact {
            version,
            digest: rtk_crypto::sha256(bytes),
        };
        let mut history = self.history()?;
        let origin = history.origin.as_deref().unwrap_or(ORIGIN);
        let key = self.log_key(history.origin.as_deref())?;
        let mut log = RecordLog::open(origin.into(), MemoryStore::new())?;
        let mut heads = Vec::new();
        for leaf in &history.leaves {
            log.append(leaf.clone())?;
            heads.push(log.checkpoint(&key)?.head().clone());
        }
        let leaf = ReleaseLogLeaf {
            artifact: artifact.clone(),
            logged_at: now,
        }
        .encode()?;
        let index = log.append(leaf.clone())?;
        history.leaves.push(leaf.clone());
        let checkpoint = self.witnessed(&key, &log)?;
        let downgrade = match from {
            None => None,
            Some(from) => {
                let mut statement = DowngradeStatement {
                    from_version: from,
                    to_version: version,
                    digest: artifact.digest,
                    signatures: Vec::new(),
                };
                for key in signers {
                    statement
                        .signatures
                        .push(sign_downgrade(key, origin, 0, from, &artifact)?);
                }
                Some(statement)
            }
        };
        let record = ReleaseRecord {
            update: ReleaseUpdate {
                signatures: signers
                    .iter()
                    .map(|key| sign_release(key, origin, 0, &artifact))
                    .collect::<Result<_, _>>()?,
                artifact,
                log_leaf: leaf,
                log_index: index,
                inclusion_proof: log.inclusion(index)?,
                checkpoint,
                consistency_proof: Vec::new(),
                downgrade,
            },
            rotations: Vec::new(),
            trust_changes: history.changes.clone(),
            consistency: heads
                .iter()
                .map(|head| Ok((head.size, log.consistency(head)?)))
                .collect::<Result<_, rtk_kt::KtError>>()?,
        };
        self.publish(&history)?;
        Ok(record)
    }

    /// Record what a build was proved to earn, signed by both signers.
    pub fn conformance(&self, conformance: BuildConformance) -> Result<ConformanceRecord, Failure> {
        Ok(ConformanceRecord {
            signatures: self
                .signers()?
                .iter()
                .map(|key| sign_conformance(key, &conformance))
                .collect::<Result<_, _>>()?,
            conformance,
        })
    }
}

fn independence(name: &str) -> IndependenceStatement {
    IndependenceStatement {
        controlling_entity: format!("{name} entity"),
        administrators: vec![format!("{name} administrator")],
        hosting_account: format!("{name} account"),
        state_backend: format!("{name} state"),
        infrastructure: vec![format!("{name} infrastructure")],
    }
}

fn put<T: serde::Serialize>(output: &str, name: &str, value: &T) -> Result<(), Failure> {
    std::fs::create_dir_all(output)?;
    std::fs::write(Path::new(output).join(name), rtk_codec::to_vec(value)?)?;
    Ok(())
}

/// Run one command and return what it prints.
pub fn run(args: &[&str]) -> Result<String, Failure> {
    match args {
        ["trust", desk, output] => {
            put(output, "release-trust.rce", &Desk::open(desk.as_ref())?.trust()?)?;
            Ok(format!("the release trust is in {output}"))
        }
        ["sign", desk, version, rtkd, proof, output, cell_init @ ..] if cell_init.len() < 2 => {
            let desk = Desk::open(desk.as_ref())?;
            let bytes = std::fs::read(rtkd)?;
            let conformance = match *proof {
                "-" => None,
                proof => Some(rtkd_core::release_desk::proven_conformance(
                    rtkd.as_ref(),
                    proof.as_ref(),
                    cell_init.first().map(Path::new),
                    rtk_env::SystemClock.now(),
                )?),
            };
            put(
                output,
                "release.rce",
                &desk.release(version.parse()?, &bytes, None, None)?,
            )?;
            if let Some(conformance) = conformance {
                put(output, "conformance.rce", &desk.conformance(conformance)?)?;
            }
            Ok(format!("signed records are in {output}"))
        }
        ["downgrade", desk, from, version, rtkd, output] => {
            let record = Desk::open(desk.as_ref())?.release(
                version.parse()?,
                &std::fs::read(rtkd)?,
                Some(from.parse()?),
                None,
            )?;
            put(output, "release.rce", &record)?;
            Ok(format!("signed records are in {output}"))
        }
        ["new-log", desk, origin, output] => {
            let desk = Desk::open(desk.as_ref())?;
            desk.replace_log(origin)?;
            put(output, "release-trust.rce", &desk.trust()?)?;
            Ok(format!("the new release trust is in {output}"))
        }
        _ => Err("usage: release-records trust DESK OUTPUT | new-log DESK ORIGIN OUTPUT | sign DESK VERSION RTKD PROOF|- OUTPUT [CELL-INIT] | downgrade DESK FROM VERSION RTKD OUTPUT".into()),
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
