//! `rtkd release`: the commands of release signers and the release log's operator (PRD §7.8, §25
//! A2). docs/RELEASING.md walks through a release. What passes between the parties is public and
//! travels as the JSON these commands print.
use clap::Subcommand;
use rtk_types::Outcome;
use rtkd_core::{Error, Result, release::ReleaseConfiguration, release_desk as desk};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum Step {
    /// Make this signer's key on first use, and print its public key.
    SignerKey {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Promote the exact reviewed collector file for a rebuilt binary and configuration.
    SignEvidence {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        configuration: String,
        #[arg(long)]
        collector: PathBuf,
        /// Lowercase SHA-256 of the independently checked collector output.
        #[arg(long)]
        sha256: String,
        /// Independent review runs, supplied separately from test results.
        #[arg(long, requires = "reviews_sha256")]
        reviews: Option<PathBuf>,
        /// Digest authenticated with the independent reviewer.
        #[arg(long, requires = "reviews")]
        reviews_sha256: Option<String>,
    },
    /// Join what the signers printed for one evidence manifest into the file an installation takes.
    Evidence {
        /// The signers in force, as `rtkd release signers` wrote them.
        #[arg(long)]
        signers: PathBuf,
        /// One output of `sign-evidence`; give this once for each signer.
        #[arg(long = "part", required = true)]
        parts: Vec<PathBuf>,
    },
    /// Sign a package you rebuilt, as a release version of one line.
    Sign {
        #[arg(long)]
        state_dir: PathBuf,
        /// The channel file of that line. The signature holds for no other.
        #[arg(long)]
        channel: PathBuf,
        /// The signers in force, once they are no longer the ones the channel names.
        #[arg(long)]
        signers: Option<PathBuf>,
        /// The `packages.json` beside the packages you built.
        #[arg(long)]
        packages: PathBuf,
        /// The name it lists.
        #[arg(long)]
        name: String,
        /// Also allow installations of this later version to go back to it.
        #[arg(long, value_name = "VERSION")]
        downgrade_from: Option<u64>,
    },
    /// Print the signer set of these public keys, for a channel or a rotation.
    Signers {
        /// A key `signer-key` printed; once per signer.
        #[arg(long = "signer", required = true)]
        signers: Vec<PathBuf>,
        #[arg(long)]
        threshold: u8,
        /// The set in force that this one replaces.
        #[arg(long)]
        replaces: Option<PathBuf>,
    },
    /// Sign the change from one signer set to the next, as a signer that stays.
    SignRotation {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        current: PathBuf,
        #[arg(long)]
        next: PathBuf,
    },
    /// Sign that installations trust another log or other witnesses from now on, as a signer in
    /// force: after a theft of the log key, or when a witness is replaced.
    SignTrust {
        /// Threshold-signed CuratedPoolMember JSON, once per incoming witness.
        #[arg(long = "review")]
        reviews: Vec<PathBuf>,
        #[arg(long)]
        state_dir: PathBuf,
        /// The channel file that installations have now.
        #[arg(long)]
        current: PathBuf,
        /// The channel file that takes its place. Read both with `show` first.
        #[arg(long)]
        next: PathBuf,
        /// The signers in force, once they are no longer the ones the channel names.
        #[arg(long)]
        signers: Option<PathBuf>,
    },
    /// Log a change of trust that the signers signed, and have the witnesses it replaces confirm
    /// it. Every later `publish` carries it to the installations.
    ChangeTrust {
        /// The state directory of the next log, or the active log for a repair.
        #[arg(long)]
        state_dir: PathBuf,
        /// Where the `release-lines` of the log given up are, if not there as well.
        #[arg(long)]
        previous_state_dir: Option<PathBuf>,
        /// Add signatures only to an existing change in this channel's history.
        #[arg(long, conflicts_with = "previous_state_dir")]
        active_channel: Option<PathBuf>,
        /// What `sign-trust` printed; once per signer.
        #[arg(long = "signature", required = true)]
        signatures: Vec<PathBuf>,
        /// A CA certificate of the witnesses that are replaced, in DER, where they use no public
        /// one.
        #[arg(long = "witness-ca")]
        witness_ca: Vec<PathBuf>,
        /// A witness's address, where it is not public.
        #[arg(long = "witness-address", value_name = "ORIGIN=IP")]
        witness_addresses: Vec<String>,
    },
    /// Sign that a passing `system_install` proof is of this `rtkd`, so that it earns SC-2.
    SignConformance {
        #[arg(long)]
        state_dir: PathBuf,
        /// The `rtkd` you rebuilt.
        #[arg(long)]
        program: PathBuf,
        /// The proof the record will name: the first signer's.
        #[arg(long)]
        proof: PathBuf,
        /// The proof you ran yourself on the same program. The first signer leaves it out.
        #[arg(long, requires = "issued_at")]
        own_proof: Option<PathBuf>,
        /// The `rtk-cell-init` the proof ran, for veiled uses.
        #[arg(long)]
        cell_init: Option<PathBuf>,
        /// The `issued_at` the first signer's output has. The first signer leaves it out.
        #[arg(long, requires = "own_proof")]
        issued_at: Option<u64>,
    },
    /// Join what `sign-conformance` printed into the record `rtk install --conformance` takes.
    Conformance {
        #[arg(long = "signature", required = true)]
        signatures: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Print the release log's public key for one line. The first use makes the key of all lines,
    /// writes its only copy and shows once, on standard error, the passphrase that opens it.
    LogKey {
        #[arg(long)]
        state_dir: PathBuf,
        /// The log's name, different for every package line.
        #[arg(long)]
        origin: String,
        /// Where to write the copy of a new key: a medium that leaves this machine.
        #[arg(long)]
        copy: Option<PathBuf>,
    },
    /// Put the log key from its copy on this machine, with the passphrase on standard input.
    RestoreLogKey {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        copy: PathBuf,
    },
    /// Check an initial public package and write a new file only on success.
    VerifyFirst {
        /// Independently trusted channel with signed genesis and operator evidence.
        #[arg(long)]
        channel: PathBuf,
        /// The release.rce beside the downloaded package.
        #[arg(long)]
        record: PathBuf,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Put together what you established about one witness operator, unsigned.
    ReviewWitness {
        /// The channel file of a line this witness co-signs.
        #[arg(long)]
        channel: PathBuf,
        /// What `rtkd witness-configure` printed for the operator.
        #[arg(long)]
        witness: PathBuf,
        /// What `rtkd witness-statement` printed for the operator.
        #[arg(long)]
        statement: PathBuf,
        /// The key `rtkd verifier-key` printed, where the operator offers a verifier.
        #[arg(long)]
        verifier_key: Option<PathBuf>,
        /// Where the review of the operator's identity is kept.
        #[arg(long)]
        identity_review: String,
        /// Where the review of the witness's durable, rollback-protected state is kept.
        #[arg(long)]
        state_review: String,
        /// The `release.rce` you kept, at least 30 days old.
        #[arg(long)]
        first: PathBuf,
        /// Today's `release.rce` of the same line.
        #[arg(long)]
        latest: PathBuf,
    },
    /// Check that two release records prove a witness co-signed contradicting heads of one log.
    /// It prints the witness's record if they do, and fails otherwise.
    ProveEquivocation {
        /// The record of that witness, as `rtkd witness-configure` printed it.
        #[arg(long)]
        witness: PathBuf,
        #[arg(long)]
        first: PathBuf,
        #[arg(long)]
        second: PathBuf,
    },
    /// Add your signature to a review, and print it for the next signer.
    SignReview {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        channel: PathBuf,
        #[arg(long)]
        review: PathBuf,
    },
    /// Print the first list of witnesses, of these signed reviews, unsigned.
    Genesis {
        /// A review with all its signatures; once per witness, in the order of the channel.
        #[arg(long = "review", required = true)]
        reviews: Vec<PathBuf>,
        #[arg(long, default_value_t = 2)]
        required_witnesses: u8,
    },
    /// Add your signature to the first list of witnesses, and print it for the next signer.
    SignGenesis {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        genesis: PathBuf,
    },
    /// Write the channel file an installation pins.
    Channel {
        /// Public genesis list and curated members as JSON (§25 A2).
        #[arg(long)]
        genesis: Option<PathBuf>,
        /// The set `signers` printed.
        #[arg(long)]
        signers: PathBuf,
        #[arg(long)]
        origin: String,
        /// The key `log-key` printed.
        #[arg(long)]
        log_key: PathBuf,
        /// A record `rtkd witness-configure` printed; once per witness.
        #[arg(long = "witness", required = true)]
        witnesses: Vec<PathBuf>,
        /// How many independent witnesses must have co-signed.
        #[arg(long, default_value_t = 2)]
        required_witnesses: u8,
        /// The log operator's independence facts: no witness may share them.
        #[arg(long)]
        operator: PathBuf,
        /// How old a witnessed head may be, at most 24.
        #[arg(long, default_value_t = 24)]
        staleness_hours: u64,
        /// Where `package.rce` is served.
        #[arg(long)]
        endpoint: String,
        /// A CA certificate of that server, in DER.
        #[arg(long = "ca", required = true)]
        ca: Vec<PathBuf>,
        /// The server's address, where it is not public.
        #[arg(long = "address")]
        addresses: Vec<IpAddr>,
        /// The version of the package this file goes into: it will accept nothing older.
        #[arg(long)]
        package_version: Option<u64>,
        #[arg(long)]
        output: PathBuf,
        /// Also write the trust alone, as `rtk install --system --release-trust` pins it.
        #[arg(long)]
        trust_output: Option<PathBuf>,
    },
    /// Print a channel file, or a trust alone, in words, to compare with the copy you keep.
    Show {
        #[arg(long, required_unless_present = "trust", conflicts_with = "trust")]
        channel: Option<PathBuf>,
        /// What `--trust-output` wrote.
        #[arg(long)]
        trust: Option<PathBuf>,
    },
    /// Print the public digest of the broker configuration's operator statement.
    OperatorDigest {
        #[arg(long)]
        config: PathBuf,
    },
    /// Log a statement digest and return its witnessed inclusion for the broker.
    Operator {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        channel: PathBuf,
        #[arg(long)]
        digest: String,
        #[arg(long = "witness-ca")]
        witness_ca: Vec<PathBuf>,
        #[arg(long = "witness-address", value_name = "ORIGIN=IP")]
        witness_addresses: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Sign that a harness passed the tier C suite in the environment a listing names.
    SignListing {
        #[arg(long)]
        state_dir: PathBuf,
        /// The listing, as JSON: `harness`, `version`, `build_digest`, `envelope`, `idle_screen`
        /// and `signed_at`, the day of the last pass.
        #[arg(long)]
        listing: PathBuf,
        /// The harness you tested.
        #[arg(long)]
        artifact: PathBuf,
    },
    /// Log a listing the signers signed, or witness it again, and write the record that a daemon's
    /// `[agent.terminal]` names.
    LogListing {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        channel: PathBuf,
        /// What `sign-listing` printed; once per signer.
        #[arg(long = "signature", required = true)]
        signatures: Vec<PathBuf>,
        #[arg(long = "witness-ca")]
        witness_ca: Vec<PathBuf>,
        #[arg(long = "witness-address", value_name = "ORIGIN=IP")]
        witness_addresses: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Log a release the signers signed, or witness the current one again, and write what
    /// installations fetch.
    Publish {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        channel: PathBuf,
        #[arg(long, requires = "signatures")]
        artifact: Option<PathBuf>,
        /// What `sign` printed; once per signer.
        #[arg(long = "signature", requires = "artifact")]
        signatures: Vec<PathBuf>,
        /// What `sign-rotation` printed; once per signer that stays.
        #[arg(long = "rotation")]
        rotations: Vec<PathBuf>,
        /// What `conformance` joined for this `rtkd` from proofs of `user_install`, so that ordinary
        /// Linux installs that confine all their agents earn SC-2. Witnessing again keeps it.
        #[arg(long)]
        conformance: Option<PathBuf>,
        /// A CA certificate of the witnesses, in DER, where they use no public one.
        #[arg(long = "witness-ca")]
        witness_ca: Vec<PathBuf>,
        /// A witness's address, where it is not public.
        #[arg(long = "witness-address", value_name = "ORIGIN=IP")]
        witness_addresses: Vec<String>,
        #[arg(long)]
        output: PathBuf,
    },
}

pub fn run(step: Step) -> Result<()> {
    match step {
        Step::SignEvidence {
            state_dir,
            binary,
            configuration,
            collector,
            sha256,
            reviews,
            reviews_sha256,
        } => print(&desk::sign_evidence(
            &state_dir,
            &binary,
            &configuration,
            &collector,
            &sha256,
            reviews.as_deref().zip(reviews_sha256.as_deref()),
        )?),
        Step::Evidence { signers, parts } => {
            print(&desk::join_evidence(&read(&signers)?, read_all(&parts)?)?)
        }
        Step::SignerKey { state_dir } => print(&desk::signer_key(&state_dir)?),
        Step::Sign {
            state_dir,
            channel,
            signers,
            packages,
            name,
            downgrade_from,
        } => print(&desk::sign(
            &state_dir,
            &channel,
            signers.as_deref().map(read).transpose()?,
            &packages,
            &name,
            downgrade_from,
        )?),
        Step::Signers {
            signers,
            threshold,
            replaces,
        } => {
            let mut set = desk::signers(read_all(&signers)?, threshold)?;
            if let Some(replaced) = replaces {
                let replaced: rtk_kt::ReleaseSignerSet = read(&replaced)?;
                set.generation = replaced
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| malformed("release signer generation"))?;
            }
            print(&set)
        }
        Step::SignRotation {
            state_dir,
            current,
            next,
        } => print(&desk::sign_rotation(
            &state_dir,
            &read(&current)?,
            read(&next)?,
        )?),
        Step::SignTrust {
            reviews,
            state_dir,
            current,
            next,
            signers,
        } => print(&desk::sign_trust_change(
            &state_dir,
            &current,
            &next,
            signers.as_deref().map(read).transpose()?,
            read_all(&reviews)?,
        )?),
        Step::ChangeTrust {
            state_dir,
            previous_state_dir,
            active_channel,
            signatures,
            witness_ca,
            witness_addresses,
        } => crate::runtime()?.block_on(desk::change_trust(
            &state_dir,
            previous_state_dir.as_deref(),
            active_channel.as_deref(),
            witness_network(&witness_ca, &witness_addresses)?,
            read_all(&signatures)?,
        )),
        Step::SignConformance {
            state_dir,
            program,
            proof,
            own_proof,
            cell_init,
            issued_at,
        } => {
            let issued_at = issued_at.map_or_else(
                || rtk_env::Clock::now(&rtk_env::SystemClock),
                rtk_types::Timestamp::from_millis,
            );
            let statement =
                desk::proven_conformance(&program, &proof, cell_init.as_deref(), issued_at)?;
            if let Some(own) = own_proof {
                let own =
                    desk::proven_conformance(&program, &own, cell_init.as_deref(), issued_at)?;
                if own.constructions != statement.constructions {
                    return Err(malformed("your own proof of the same construction"));
                }
            }
            print(&desk::sign_conformance(&state_dir, statement)?)
        }
        Step::Conformance { signatures, output } => {
            std::fs::write(output, desk::conformance(read_all(&signatures)?)?)?;
            Ok(())
        }
        Step::LogKey {
            state_dir,
            origin,
            copy,
        } => {
            let (key, passphrase) = desk::log_key(&state_dir, &origin, copy.as_deref())?;
            if let Some(passphrase) = passphrase {
                eprintln!(
                    "Passphrase of the copy, shown only now. Keep it apart from the copy:\n{}",
                    passphrase.expose_secret()
                );
            }
            print(&key)
        }
        Step::RestoreLogKey { state_dir, copy } => {
            let mut line = zeroize::Zeroizing::new(String::new());
            std::io::stdin().read_line(&mut line)?;
            let passphrase = rtk_crypto::Passphrase::new(line.trim().to_owned());
            desk::restore_log_key(&state_dir, &copy, &passphrase)
        }
        Step::VerifyFirst {
            channel,
            record,
            artifact,
            output,
        } => print(&desk::verify_first(&channel, &record, &artifact, &output)?),
        Step::ReviewWitness {
            channel,
            witness,
            statement,
            verifier_key,
            identity_review,
            state_review,
            first,
            latest,
        } => print(&desk::review_witness(
            &channel,
            desk::WitnessReview {
                record: read(&witness)?,
                statement: read(&statement)?,
                verifier_key: verifier_key.as_deref().map(read).transpose()?,
                identity_review,
                state_review,
            },
            &first,
            &latest,
        )?),
        Step::ProveEquivocation {
            witness,
            first,
            second,
        } => print(&desk::prove_equivocation(read(&witness)?, &first, &second)?),
        Step::SignReview {
            state_dir,
            channel,
            review,
        } => print(&desk::sign_review(&state_dir, &channel, read(&review)?)?),
        Step::Genesis {
            reviews,
            required_witnesses,
        } => print(&desk::genesis(read_all(&reviews)?, required_witnesses)),
        Step::SignGenesis { state_dir, genesis } => {
            print(&desk::sign_genesis(&state_dir, read(&genesis)?)?)
        }
        Step::Channel {
            genesis,
            signers,
            origin,
            log_key,
            witnesses,
            required_witnesses,
            operator,
            staleness_hours,
            endpoint,
            ca,
            addresses,
            package_version,
            output,
            trust_output,
        } => {
            let trust = rtk_kt::ReleaseTrust {
                signers: read(&signers)?,
                witnesses: rtk_kt::WitnessPolicy::new(
                    required_witnesses,
                    read_all(&witnesses)?,
                    read(&operator)?,
                )
                .map_err(|_| malformed("release witnesses"))?,
                origin,
                log_key: read(&log_key)?,
                max_staleness: rtk_types::DurationMs::from_hours(staleness_hours),
            };
            // The package cannot hold its own digest. The version before it, with a digest no
            // package has, refuses everything older and still accepts the package itself.
            let installer_artifact = package_version.map(|version| rtk_kt::ReleaseArtifact {
                version: version.saturating_sub(1),
                digest: [0; 32],
            });
            let configuration = ReleaseConfiguration {
                trust,
                genesis: genesis.as_deref().map(read).transpose()?,
                installer_artifact,
                endpoint,
                ca: files(&ca)?,
                addresses,
            };
            let channel = desk::channel(&configuration)?;
            if let Some(path) = trust_output {
                let trust = rtk_codec::to_vec(&configuration.trust)
                    .map_err(|_| malformed("release trust"))?;
                std::fs::write(path, trust)?;
            }
            std::fs::write(output, channel)?;
            Ok(())
        }
        Step::Show { channel, trust } => {
            let text = match (channel, trust) {
                (Some(channel), _) => desk::show_channel(&channel)?,
                (None, Some(trust)) => desk::show_trust(&trust)?,
                (None, None) => return Err(malformed("--channel or --trust")),
            };
            print!("{text}");
            Ok(())
        }
        Step::OperatorDigest { config } => {
            println!("{}", desk::operator_digest(&config)?);
            Ok(())
        }
        Step::Operator {
            state_dir,
            channel,
            digest,
            witness_ca,
            witness_addresses,
            output,
        } => crate::runtime()?.block_on(desk::publish_operator(
            &state_dir,
            &channel,
            witness_network(&witness_ca, &witness_addresses)?,
            &digest,
            &output,
        )),
        Step::SignListing {
            state_dir,
            listing,
            artifact,
        } => print(&desk::sign_listing(&state_dir, read(&listing)?, &artifact)?),
        Step::LogListing {
            state_dir,
            channel,
            signatures,
            witness_ca,
            witness_addresses,
            output,
        } => crate::runtime()?.block_on(desk::log_listing(
            &state_dir,
            &channel,
            witness_network(&witness_ca, &witness_addresses)?,
            read_all(&signatures)?,
            &output,
        )),
        Step::Publish {
            state_dir,
            channel,
            artifact,
            signatures,
            rotations,
            conformance,
            witness_ca,
            witness_addresses,
            output,
        } => {
            let network = witness_network(&witness_ca, &witness_addresses)?;
            let release = artifact
                .map(|artifact| Ok::<_, Error>((std::fs::read(artifact)?, read_all(&signatures)?)))
                .transpose()?;
            print(&crate::runtime()?.block_on(desk::publish(
                &state_dir,
                &channel,
                network,
                release,
                read_all(&rotations)?,
                conformance.map(|record| read(&record)).transpose()?,
                &output,
            ))?)
        }
    }
}

/// The route to witnesses with certificates or addresses of their own.
fn witness_network(ca: &[PathBuf], addresses: &[String]) -> Result<desk::WitnessNetwork> {
    Ok(desk::WitnessNetwork {
        ca: files(ca)?,
        internal_destinations: addresses
            .iter()
            .map(|entry| {
                let (origin, address) = entry.rsplit_once('=')?;
                Some((origin.to_owned(), vec![address.parse().ok()?]))
            })
            .collect::<Option<_>>()
            .ok_or_else(|| malformed("--witness-address ORIGIN=IP"))?,
    })
}

fn malformed(context: &'static str) -> Error {
    Error::refused(Outcome::Malformed, context)
}
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&std::fs::read(path)?).map_err(|_| malformed("release input file"))
}
fn read_all<T: DeserializeOwned>(paths: &[PathBuf]) -> Result<Vec<T>> {
    paths.iter().map(|path| read(path)).collect()
}
pub fn files(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    paths.iter().map(|path| Ok(std::fs::read(path)?)).collect()
}
pub fn print(value: &impl Serialize) -> Result<()> {
    let mut text =
        serde_json::to_vec(value).map_err(|_| Error::refused(Outcome::Failed, "release output"))?;
    text.push(b'\n');
    std::io::Write::write_all(&mut std::io::stdout().lock(), &text)?;
    Ok(())
}
