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
    CheckpointNote, Cosignature, DowngradeStatement, IndependenceStatement, LogHead, MemoryStore,
    NoteRole, RecordLog, ReleaseArtifact, ReleaseLogLeaf, ReleaseSignerSet, ReleaseTrust,
    ReleaseUpdate, TransparencySigningKey, TrustChange, WitnessPolicy, WitnessRecord,
    sign_downgrade, sign_release, sign_trust_change,
};
use rtk_sdk::installation::{BuildConformance, ConformanceRecord, sign_conformance};
use rtk_types::DurationMs;
use rtkd_core::release::ReleaseRecord;
use std::path::{Path, PathBuf};

type Failure = Box<dyn std::error::Error>;

const ORIGIN: &str = "release.ratatoskr.invalid/log";
const LOG: &str = "release-log";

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

    /// The name of the log in use, and its key.
    fn log_key(&self) -> Result<(String, TransparencySigningKey), Failure> {
        let origin = match std::fs::read_to_string(self.directory.join("origin")) {
            Ok(origin) => origin,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok((ORIGIN.into(), self.note(LOG, NoteRole::Log)?));
            }
            Err(error) => return Err(error.into()),
        };
        let key = self.note(&origin, NoteRole::Log)?;
        Ok((origin, key))
    }

    /// The head of `log` as both witnesses see it.
    fn witnessed(&self, log: &RecordLog<MemoryStore>) -> Result<CheckpointNote, Failure> {
        let now = rtk_env::SystemClock.now();
        let mut checkpoint = log.checkpoint(&self.log_key()?.1)?;
        for name in ["release-w1", "release-w2"] {
            let key = self.note(name, NoteRole::Witness)?;
            let signature =
                Cosignature::sign(&key, &checkpoint, now)?.to_note_signature(&key.public_key());
            checkpoint = checkpoint.with_signature(signature)?;
        }
        Ok(checkpoint)
    }

    /// Every change of trust so far, which each record carries.
    fn trust_changes(&self) -> Result<Vec<TrustChange>, Failure> {
        match std::fs::read(self.directory.join("trust-changes.rce")) {
            Ok(bytes) => Ok(rtk_codec::from_slice(&bytes)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }

    /// Give up the log and its key, and go on in the new log `origin`.
    pub fn replace_log(&self, origin: &str) -> Result<(), Failure> {
        let previous = self.trust()?;
        std::fs::write(self.directory.join("origin"), origin)?;
        let next = self.trust()?;
        let leaf = TrustChange::leaf(&previous, &next)?;
        let leaves = vec![leaf.clone()];
        std::fs::write(self.directory.join("log.rce"), rtk_codec::to_vec(&leaves)?)?;
        let mut log = RecordLog::open(origin.into(), MemoryStore::new())?;
        let log_index = log.append(leaf)?;
        let mut changes = self.trust_changes()?;
        changes.push(TrustChange {
            signatures: self
                .signers()?
                .iter()
                .map(|key| sign_trust_change(key, &previous, &next))
                .collect::<Result<_, _>>()?,
            log_index,
            inclusion_proof: log.inclusion(log_index)?,
            checkpoint: self.witnessed(&log)?,
            previous,
            next,
        });
        std::fs::write(
            self.directory.join("trust-changes.rce"),
            rtk_codec::to_vec(&changes)?,
        )?;
        Ok(())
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
        let (origin, log_key) = self.log_key()?;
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
            origin,
            log_key: log_key.public_key(),
            max_staleness: DurationMs::from_hours(1),
        })
    }

    /// The log as it stands, its leaves, and every head an installation may have seen last.
    #[allow(clippy::type_complexity)]
    fn log(&self) -> Result<(RecordLog<MemoryStore>, Vec<Vec<u8>>, Vec<LogHead>), Failure> {
        let (origin, key) = self.log_key()?;
        let mut log = RecordLog::open(origin, MemoryStore::new())?;
        let leaves: Vec<Vec<u8>> = match std::fs::read(self.directory.join("log.rce")) {
            Ok(bytes) => rtk_codec::from_slice(&bytes)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let mut heads = Vec::new();
        for leaf in &leaves {
            log.append(leaf.clone())?;
            heads.push(log.checkpoint(&key)?.head().clone());
        }
        Ok((log, leaves, heads))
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
        let (mut log, mut leaves, heads) = self.log()?;
        let (origin, _) = self.log_key()?;
        let leaf = ReleaseLogLeaf {
            artifact: artifact.clone(),
            logged_at: now,
        }
        .encode()?;
        let index = log.append(leaf.clone())?;
        leaves.push(leaf.clone());
        std::fs::write(self.directory.join("log.rce"), rtk_codec::to_vec(&leaves)?)?;
        let checkpoint = self.witnessed(&log)?;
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
                        .push(sign_downgrade(key, &origin, 0, from, &artifact)?);
                }
                Some(statement)
            }
        };
        Ok(ReleaseRecord {
            update: ReleaseUpdate {
                signatures: signers
                    .iter()
                    .map(|key| sign_release(key, &origin, 0, &artifact))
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
            trust_changes: self.trust_changes()?,
            consistency: heads
                .iter()
                .map(|head| Ok((head.size, log.consistency(head)?)))
                .collect::<Result<_, rtk_kt::KtError>>()?,
        })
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
