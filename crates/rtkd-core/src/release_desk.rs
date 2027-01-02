//! What the parties behind a release channel run (PRD §7.8, §25 A2; docs/RELEASING.md).
//!
//! Each signer holds one key on a machine of their own and signs the package they rebuilt. The
//! log's operator holds the log key and no signing key: it logs a release only when the threshold
//! signed it, has the witnesses co-sign, and writes what installations fetch. One log serves one
//! package line, because its origin is what an installation pins to tell the lines apart.
#![cfg(any(unix, windows))]

use crate::{
    Error, Result,
    release::{
        ListingRecord, MAX_PACKAGE, ReleaseConfiguration, ReleasePackage, ReleaseRecord, in_force,
    },
};
pub use rtk_broker::witnessing::WitnessNetwork;
use rtk_crypto::{
    KeyClass, KeyStore, OsRng, Passphrase, SeededRng, SigningKey, VerifyingKey, X25519Secret,
};
use rtk_env::Clock;
use rtk_kt::{
    DowngradeStatement, LogHead, MemoryStore, NoteRole, RecordLog, ReleaseArtifact, ReleaseChannel,
    ReleaseLogLeaf, ReleaseSignature, ReleaseSignerSet, ReleaseTrust, ReleaseUpdate, SqliteStore,
    TransparencyPublicKey, TransparencySigningKey, TrustChange,
};
use rtk_sdk::installation::{BuildConformance, ConformanceRecord};
use rtk_types::{HasOutcome, Outcome, Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const SIGNER_KEY: &str = "rtkd.release.signer";
const LOG_KEY: &str = "rtkd.release.log-seed";
const CURRENT: &str = "current.rce";
const ROTATIONS: &str = "rotations.rce";
const TRUST_CHANGES: &str = "trust-changes.rce";

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "release desk")
}

/// One signer's part of a release, carried to the log's operator.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRelease {
    pub artifact: ReleaseArtifact,
    pub signature: ReleaseSignature,
    /// Present when installations of this later version may go back to this release.
    pub downgrade: Option<(u64, ReleaseSignature)>,
}
/// One signer's part of a tier C listing, carried to the log's operator.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedListing {
    pub listing: rtk_adapters::pty::TierCListing,
    pub signature: ReleaseSignature,
}
/// One remaining signer's part of a change of signers.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRotation {
    pub next: ReleaseSignerSet,
    pub signature: ReleaseSignature,
}

/// One signer's part of a change of the log or its witnesses.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTrustChange {
    pub previous: ReleaseTrust,
    pub next: ReleaseTrust,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviews: Vec<rtk_kt::CuratedPoolMember>,
    pub signature: ReleaseSignature,
}

/// One signer's part of a conformance record.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedConformance {
    pub conformance: BuildConformance,
    pub signature: ReleaseSignature,
}

type Rotations = Vec<(ReleaseSignerSet, Vec<ReleaseSignature>)>;

/// The release the log serves, with everything but its place in the log.
#[derive(Clone, Serialize, Deserialize)]
struct Current {
    artifact: ReleaseArtifact,
    signatures: Vec<ReleaseSignature>,
    downgrade: Option<DowngradeStatement>,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
}

/// This signer's public key, made on first use. The key never leaves `state`.
pub fn signer_key(state: &Path) -> Result<VerifyingKey> {
    if let Some(key) = crate::provider::offline(state, "release-signer", KeyClass::ReleaseSigner)? {
        return Ok(key.verifying_key());
    }
    let keys = crate::custody::key_store(&state.join("release-signer"))?;
    if let Some(key) = keys.signing_key(SIGNER_KEY).map_err(domain)? {
        return Ok(key.verifying_key());
    }
    let key = SigningKey::generate(&mut OsRng, KeyClass::ReleaseSigner);
    keys.put_signing_key(SIGNER_KEY, &key).map_err(domain)?;
    Ok(key.verifying_key())
}

fn signer(state: &Path) -> Result<SigningKey> {
    if let Some(key) = crate::provider::offline(state, "release-signer", KeyClass::ReleaseSigner)? {
        return Ok(key);
    }
    let directory = state.join("release-signer");
    if !directory.is_dir() {
        return Err(Error::refused(Outcome::NotFound, "release signer key"));
    }
    crate::custody::key_store(&directory)?
        .signing_key(SIGNER_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "release signer key"))
}

/// The part of `packages.json` (`cargo xtask package`) that a signer needs.
#[derive(Deserialize)]
struct PackageList {
    packages: Vec<ListedPackage>,
}
#[derive(Deserialize)]
struct ListedPackage {
    name: String,
    file: PathBuf,
    version: u64,
    sha256: String,
}

/// Sign the package `name` of the list at `packages`, whose files lie beside it, as a release of
/// the line that `channel` pins. The version is the list's: a number typed by hand and one too
/// high would make installations refuse every release up to it. With `downgrade_from`, sign also that an installation of that later version may go back to it. After a
/// change of signers, `signers` is the set in force; the channel keeps naming the first.
pub fn sign(
    state: &Path,
    channel: &Path,
    signers: Option<ReleaseSignerSet>,
    packages: &Path,
    name: &str,
    downgrade_from: Option<u64>,
) -> Result<SignedRelease> {
    let list: PackageList = serde_json::from_slice(&std::fs::read(packages)?)
        .map_err(|_| Error::malformed("package list"))?;
    let package = list
        .packages
        .into_iter()
        .find(|package| package.name == name)
        .ok_or_else(|| Error::refused(Outcome::NotFound, "a package of that name in the list"))?;
    let version = package.version;
    if downgrade_from.is_some_and(|from| from <= version) {
        return Err(Error::malformed(
            "a downgrade goes back from a later version",
        ));
    }
    let key = signer(state)?;
    let trust = read::<ReleaseConfiguration>(channel)?.trust;
    let signers = signers.unwrap_or(trust.signers);
    if !signers.keys.contains(&key.verifying_key()) {
        return Err(Error::denied("this key is not one of the signers in force"));
    }
    let (origin, generation) = (trust.origin.as_str(), signers.generation);
    let artifact = ReleaseArtifact {
        version,
        digest: rtk_crypto::sha256(&std::fs::read(packages.with_file_name(&package.file))?),
    };
    if data_encoding::HEXLOWER.encode(&artifact.digest) != package.sha256 {
        return Err(Error::denied("the file is not the one in the list"));
    }
    Ok(SignedRelease {
        signature: rtk_kt::sign_release(&key, origin, generation, &artifact).map_err(domain)?,
        downgrade: downgrade_from
            .map(|from| {
                let signature = rtk_kt::sign_downgrade(&key, origin, generation, from, &artifact)?;
                Ok((from, signature))
            })
            .transpose()
            .map_err(|error: rtk_kt::KtError| domain(error))?,
        artifact,
    })
}

/// Sign the change from the signers in force to `next` (§7.8 signer compromise).
pub fn sign_rotation(
    state: &Path,
    current: &ReleaseSignerSet,
    next: ReleaseSignerSet,
) -> Result<SignedRotation> {
    signers(next.keys.clone(), next.threshold)?;
    let signature =
        rtk_kt::sign_release_signer_rotation(&signer(state)?, current, &next).map_err(domain)?;
    Ok(SignedRotation { next, signature })
}

/// What a release signer established about a witness operator (§25 A2).
pub struct WitnessReview {
    /// What `rtkd witness-configure` and `rtkd witness-statement` printed for the operator.
    pub record: rtk_kt::WitnessRecord,
    pub statement: crate::roles::WitnessStatement,
    pub verifier_key: Option<VerifyingKey>,
    /// Where the reviews of the identity and of the durable state are kept.
    pub identity_review: String,
    pub state_review: String,
}

/// Put together the review of one witness operator, still unsigned. `first` and `latest` are two
/// `release.rce` files of the line in `channel`, at least 30 days apart. The later one brings the
/// proof that its log continues the earlier one.
pub fn review_witness(
    channel: &Path,
    review: WitnessReview,
    first: &Path,
    latest: &Path,
) -> Result<rtk_kt::CuratedPoolMember> {
    let first: ReleaseRecord = read(first)?;
    let latest: ReleaseRecord = read(latest)?;
    let history = [first.update.checkpoint, latest.update.checkpoint];
    let consistency_proof = if history[0].head().size == history[1].head().size {
        Vec::new()
    } else {
        latest
            .consistency
            .get(&history[0].head().size)
            .cloned()
            .ok_or_else(|| {
                Error::malformed("the later release does not continue the earlier one")
            })?
    };
    let member = rtk_kt::CuratedPoolMember {
        verifier_key: review.verifier_key,
        witness: review.record,
        operator_statement: review.statement.operator_statement,
        operator_key: review.statement.operator_key,
        identity_review_record: review.identity_review,
        durable_state_review_record: review.state_review,
        release_history: history,
        consistency_proof,
        signatures: Vec::new(),
    };
    check_review(channel, &member)?;
    Ok(member)
}

/// Check that the releases of two records prove a witness co-signed contradicting heads of one log
/// (§25 A2). The signers then leave it out of the next trust.
pub fn prove_equivocation(
    witness: rtk_kt::WitnessRecord,
    first: &Path,
    second: &Path,
) -> Result<rtk_kt::WitnessRecord> {
    let first: ReleaseRecord = read(first)?;
    let second: ReleaseRecord = read(second)?;
    witness
        .proves_equivocation(&first.update.checkpoint, &second.update.checkpoint)
        .map_err(domain)?;
    Ok(witness)
}

fn check_review(channel: &Path, member: &rtk_kt::CuratedPoolMember) -> Result<()> {
    let trust = read::<ReleaseConfiguration>(channel)?.trust;
    member
        .check(
            &trust.signers.keys,
            &trust.origin,
            &trust.log_key,
            rtk_env::SystemClock.now(),
        )
        .map_err(domain)
}

/// Add this signer's signature to a review. The signers pass one file from hand to hand.
pub fn sign_review(
    state: &Path,
    channel: &Path,
    mut member: rtk_kt::CuratedPoolMember,
) -> Result<rtk_kt::CuratedPoolMember> {
    check_review(channel, &member)?;
    let signature = rtk_kt::sign_pool_curation(&signer(state)?, &member).map_err(domain)?;
    add_signature(&mut member.signatures, signature);
    Ok(member)
}

/// The first list of witnesses, of these reviewed operators, still unsigned (§25 A2).
pub fn genesis(members: Vec<rtk_kt::CuratedPoolMember>, required: u8) -> crate::release::Genesis {
    let witnesses = members
        .iter()
        .map(|member| member.witness.clone())
        .collect();
    crate::release::Genesis {
        list: rtk_kt::WitnessList::new(0, required, witnesses, None),
        members,
    }
}

/// Add this signer's signature to the first list of witnesses.
pub fn sign_genesis(
    state: &Path,
    mut genesis: crate::release::Genesis,
) -> Result<crate::release::Genesis> {
    let list = &genesis.list;
    if list.version != 0
        || list.previous_digest.is_some()
        || !list
            .witnesses
            .iter()
            .eq(genesis.members.iter().map(|member| &member.witness))
    {
        return Err(Error::malformed(
            "a first list of exactly the reviewed witnesses",
        ));
    }
    let signature = rtk_kt::sign_witness_list(&signer(state)?, list).map_err(domain)?;
    add_signature(&mut genesis.list.signatures, signature);
    Ok(genesis)
}

fn add_signature(signatures: &mut Vec<ReleaseSignature>, signature: ReleaseSignature) {
    signatures.retain(|known| known.signer != signature.signer);
    signatures.push(signature);
}

/// Sign that installations which trust the channel file `previous` trust `next` from now on (§7.8,
/// §25 A2): after a theft of the log key, or for other witnesses. `signers` is the set in force,
/// where it is no longer the one that `previous` names.
pub fn sign_trust_change(
    state: &Path,
    previous: &Path,
    next: &Path,
    signers: Option<ReleaseSignerSet>,
    reviews: Vec<rtk_kt::CuratedPoolMember>,
) -> Result<SignedTrustChange> {
    let previous = read::<ReleaseConfiguration>(previous)?.trust;
    let next = read::<ReleaseConfiguration>(next)?.trust;
    check_trust(&next)?;
    let key = signer(state)?;
    let signers = signers.as_ref().unwrap_or(&previous.signers);
    TrustChange::verify_new_witnesses(
        &previous,
        &next,
        &reviews,
        signers,
        rtk_env::SystemClock.now(),
    )
    .map_err(domain)?;
    if !signers.keys.contains(&key.verifying_key()) {
        return Err(Error::denied("this key is not one of the signers in force"));
    }
    let signature = rtk_kt::sign_trust_change(&key, &previous, &next).map_err(|_| {
        Error::malformed("the next channel needs the same signers, and a new log name with a new log key or neither")
    })?;
    Ok(SignedTrustChange {
        reviews,
        previous,
        next,
        signature,
    })
}

/// What a passing `system_install` proof of exactly this `rtkd` supports (§25 F2), and of this
/// `rtk-cell-init` where one is given.
pub fn proven_conformance(
    program: &Path,
    proof: &Path,
    cell_init: Option<&Path>,
    issued_at: Timestamp,
) -> Result<BuildConformance> {
    let digest =
        |path: &Path| -> Result<[u8; 32]> { Ok(rtk_crypto::sha256(&std::fs::read(path)?)) };
    let named = |value: &serde_json::Value, digest: &[u8; 32]| {
        value.as_str() == Some(&data_encoding::HEXLOWER.encode(digest))
    };
    let bytes = std::fs::read(proof)?;
    let proof: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| Error::malformed("installation proof"))?;
    let construction = proof["construction"]
        .as_str()
        .ok_or_else(|| Error::malformed("installation proof construction"))?;
    let build = digest(program)?;
    if proof["passed"] != true || !named(&proof["build"], &build) {
        return Err(Error::denied(
            "the proof did not pass, or is of another build",
        ));
    }
    let cell_init = cell_init.map(digest).transpose()?;
    if cell_init.is_some_and(|digest| !named(&proof["cell_init"], &digest)) {
        return Err(Error::denied(
            "the proof ran no veiled use with this rtk-cell-init",
        ));
    }
    Ok(BuildConformance {
        sha256: build,
        constructions: [construction.to_owned()].into(),
        cell_init,
        proof: rtk_crypto::sha256(&bytes),
        issued_at,
    })
}

/// Sign a conformance statement as this signer.
pub fn sign_conformance(state: &Path, conformance: BuildConformance) -> Result<SignedConformance> {
    let signature =
        rtk_sdk::installation::sign_conformance(&signer(state)?, &conformance).map_err(domain)?;
    Ok(SignedConformance {
        conformance,
        signature,
    })
}

/// Join the signers' parts, which must all be the same statement.
pub fn conformance(parts: Vec<SignedConformance>) -> Result<Vec<u8>> {
    let first = parts
        .first()
        .ok_or_else(|| Error::malformed("a conformance record without signatures"))?;
    let conformance = first.conformance.clone();
    if parts.iter().any(|part| part.conformance != conformance) {
        return Err(Error::denied("a signature is about another statement"));
    }
    rtk_codec::to_vec(&ConformanceRecord {
        conformance,
        signatures: parts.into_iter().map(|part| part.signature).collect(),
    })
    .map_err(domain)
}

/// Binds an offline copy to its purpose.
const COPY_CONTEXT: &[u8] = b"ratatoskr.release-log-key-copy/1";

/// The log operator's public key for the log `origin`. One secret in the state directory gives
/// every log a key pair of its own. It is made on first use, together with its only copy, at `copy`: an installation
/// pins this key for good, and the key store cannot leave its machine (docs/RELEASING.md). The
/// passphrase that opens the copy is returned that one time.
pub fn log_key(
    state: &Path,
    origin: &str,
    copy: Option<&Path>,
) -> Result<(TransparencyPublicKey, Option<Passphrase>)> {
    LogHead::empty(origin).map_err(domain)?;
    let keys = crate::custody::key_store(&state.join("release-log"))?;
    let exists = keys.agreement_key(LOG_KEY).map_err(domain)?.is_some();
    let passphrase = match (exists, copy) {
        (true, None) => None,
        (true, Some(_)) => {
            return Err(Error::denied("the log key exists, and has its copy"));
        }
        (false, None) => return Err(Error::malformed("a new log key needs a place for its copy")),
        (false, Some(copy)) => {
            use rand_core::RngCore;
            let mut seed = Zeroizing::new([0; 32]);
            OsRng.fill_bytes(&mut *seed);
            let passphrase = Passphrase::generate(&mut OsRng, 128).map_err(domain)?;
            let wrapped = rtk_crypto::wrap_with_passphrase(
                &mut OsRng,
                &passphrase,
                Default::default(),
                COPY_CONTEXT,
                &*seed,
            )
            .map_err(domain)?;
            // The copy is on disk before the key can be used.
            let mut file = rtk_crypto::private_fs::create(copy)?;
            std::io::Write::write_all(&mut file, &rtk_codec::to_vec(&wrapped).map_err(domain)?)?;
            file.sync_all()?;
            store_log_secret(&*keys, &seed)?;
            Some(passphrase)
        }
    };
    drop(keys);
    Ok((log_signer(state, origin)?.public_key(), passphrase))
}

/// Put the log key from its offline copy on a new machine, after the old one was lost.
pub fn restore_log_key(state: &Path, copy: &Path, passphrase: &Passphrase) -> Result<()> {
    let wrapped: rtk_crypto::PassphraseWrapped = read(copy)?;
    let seed = rtk_crypto::unwrap_with_passphrase(&wrapped, passphrase, COPY_CONTEXT)
        .map_err(|_| Error::denied("the passphrase does not open this copy"))?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        seed.as_slice()
            .try_into()
            .map_err(|_| Error::malformed("log key copy"))?,
    );
    let keys = crate::custody::key_store(&state.join("release-log"))?;
    if keys.agreement_key(LOG_KEY).map_err(domain)?.is_some() {
        return Err(Error::denied("this machine has a log key already"));
    }
    store_log_secret(&*keys, &seed)
}

fn store_log_secret(keys: &impl KeyStore, seed: &[u8; 32]) -> Result<()> {
    let secret = X25519Secret::generate(&mut SeededRng::from_seed(*seed));
    keys.put_agreement_key(LOG_KEY, &secret).map_err(domain)
}

/// Where a log and the release it serves are kept. Everything there is public, and apart from the
/// key, so that the operator can copy it.
fn line(state: &Path, origin: &str) -> Result<PathBuf> {
    let directory = line_path(state, origin);
    std::fs::create_dir_all(&directory)?;
    Ok(directory)
}
fn line_path(state: &Path, origin: &str) -> PathBuf {
    let name = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(origin.as_bytes())[..16]);
    state.join("release-lines").join(name)
}

fn log_signer(state: &Path, origin: &str) -> Result<TransparencySigningKey> {
    crate::roles::note_signer(
        &state.join("release-log"),
        origin,
        NoteRole::Log,
        LOG_KEY,
        b"ratatoskr.release-log.c2sp-seed/1",
    )
    .map(|(_, key)| key)
}

/// A set of signers of whom no single one can release anything (§7.8).
pub fn signers(keys: Vec<VerifyingKey>, threshold: u8) -> Result<ReleaseSignerSet> {
    if threshold < 2 {
        return Err(Error::denied("a release needs at least two signers"));
    }
    ReleaseSignerSet::new(keys, threshold).map_err(domain)
}

/// Refuse a trust under which a single party, or half of the witnesses, could decide.
fn check_trust(trust: &ReleaseTrust) -> Result<()> {
    let set = &trust.signers;
    signers(set.keys.clone(), set.threshold)?;
    if trust.log_key.name() != trust.origin {
        return Err(Error::denied("the log key belongs to another line"));
    }
    // With half of the witnesses or fewer, the log's operator could show each half another log.
    let witnesses = &trust.witnesses;
    if usize::from(witnesses.k) * 2 <= witnesses.witnesses.len() {
        return Err(Error::denied("a release needs a majority of the witnesses"));
    }
    trust.validate().map_err(domain)
}

/// The installer authenticates the channel alongside the binary. A private
/// channel need not have a public pool. Invalid public evidence fails closed.
pub(crate) fn deployment_pool() -> Result<Option<crate::release::Genesis>> {
    let Some(path) = crate::user_service::packaged_channel("rtkd")? else {
        return Ok(None);
    };
    let config: ReleaseConfiguration = read(&path)?;
    if config.genesis.is_some() {
        check_genesis(&config, rtk_env::SystemClock.now())?;
    }
    Ok(config.genesis)
}

/// Check the exact list the installer will use, against the same line's keys and history.
fn check_genesis(config: &ReleaseConfiguration, now: Timestamp) -> Result<()> {
    let trust = &config.trust;
    check_trust(trust)?;
    let genesis = config
        .genesis
        .as_ref()
        .ok_or_else(|| domain(rtk_kt::KtError::WitnessListInvalid))?;
    let policy = &trust.witnesses;
    policy.validate_genesis_pins().map_err(domain)?;
    if genesis.list.k != policy.k
        || genesis.list.witnesses != policy.witnesses
        || genesis.members.len() != policy.witnesses.len()
    {
        return Err(domain(rtk_kt::KtError::WitnessListInvalid));
    }
    let pool = rtk_kt::WitnessPool::new(
        genesis.members.clone(),
        trust.signers.clone(),
        &trust.origin,
        trust.log_key.clone(),
    )
    .map_err(domain)?;
    genesis.list.validate_genesis(now, &pool).map_err(domain)
}

/// Write only verified bytes to a new file. The verifier and channel come from outside the
/// download. No broker, network request, persistent installation or signing key is involved.
pub fn verify_first(
    channel: &Path,
    record: &Path,
    artifact: &Path,
    output: &Path,
) -> Result<ReleaseArtifact> {
    use std::io::{Read, Write};
    let config: ReleaseConfiguration = read(channel)?;
    let now = rtk_env::SystemClock.now();
    check_genesis(&config, now)?;
    let mut verifier = ReleaseChannel::open(":memory:", config.trust.clone()).map_err(domain)?;
    if let Some(pin) = &config.installer_artifact {
        verifier.pin_installer_artifact(pin).map_err(domain)?;
    }
    let record: ReleaseRecord = read(record)?;
    let mut bytes = Vec::new();
    std::fs::File::open(artifact)?
        .take(MAX_PACKAGE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PACKAGE {
        return Err(Error::malformed("first package size"));
    }
    crate::release::accept(&mut verifier, &config.trust, &record, &bytes, now)?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    pending.write_all(&bytes)?;
    pending.as_file().sync_all()?;
    pending
        .persist_noclobber(output)
        .map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(parent)?;
    Ok(record.update.artifact)
}

/// Encode a channel an installation can pin, after checking it as the installation will.
pub fn channel(configuration: &ReleaseConfiguration) -> Result<Vec<u8>> {
    if configuration.genesis.is_some() {
        check_genesis(configuration, rtk_env::SystemClock.now())?;
    } else {
        check_trust(&configuration.trust)?;
    }
    let bytes = rtk_codec::to_vec(configuration).map_err(domain)?;
    if bytes.len() > 256 * 1024 {
        return Err(Error::malformed("release configuration size"));
    }
    Ok(bytes)
}

/// The trust in a channel file, or alone as `rtk install --system` pins it, in words: for a person
/// to compare with the copy they keep. Who pins it trusts exactly these keys. Values that a party
/// chose are quoted, so that none can imitate a line.
fn describe_trust(trust: &ReleaseTrust) -> String {
    use std::fmt::Write;
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let mut text = String::new();
    // Writing to a string cannot fail.
    let _ = writeln!(text, "Log: {:?}", trust.origin);
    let _ = writeln!(text, "Log key: {}", hex(&trust.log_key.to_bytes()));
    let _ = writeln!(
        text,
        "Signers: {} of these {}, generation {}",
        trust.signers.threshold,
        trust.signers.keys.len(),
        trust.signers.generation
    );
    for key in &trust.signers.keys {
        let _ = writeln!(text, "  {}", hex(&key.to_bytes()));
    }
    let _ = writeln!(
        text,
        "Witnesses: {} of these {}, within {} hours",
        trust.witnesses.k,
        trust.witnesses.witnesses.len(),
        trust.max_staleness.as_millis() / 3_600_000
    );
    for witness in &trust.witnesses.witnesses {
        let _ = writeln!(
            text,
            "  {:?} {} at {:?}, operated by {:?}, {:?}",
            witness.name,
            hex(&witness.public_key.to_bytes()),
            witness.cosigning_endpoint,
            witness.declared_operator,
            witness.independence,
        );
    }
    let _ = writeln!(text, "Log operator: {:?}", trust.witnesses.host_operator);
    text
}

/// A file that only holds a trust, in words.
pub fn show_trust(trust: &Path) -> Result<String> {
    Ok(describe_trust(&read(trust)?))
}

/// A channel file in words: its trust, and what it says about the download.
pub fn show_channel(channel: &Path) -> Result<String> {
    use std::fmt::Write;
    let channel: ReleaseConfiguration = read(channel)?;
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let mut text = describe_trust(&channel.trust);
    if let Some(genesis) = &channel.genesis {
        check_genesis(&channel, rtk_env::SystemClock.now())?;
        let _ = writeln!(
            text,
            "Verified genesis: {}",
            hex(&genesis.list.digest().map_err(domain)?)
        );
        for member in &genesis.members {
            if let Some(key) = member.verifier_key {
                let _ = writeln!(
                    text,
                    "Reviewed verifier {} operated by {:?}",
                    hex(&key.to_bytes()),
                    member.witness.declared_operator
                );
            }
        }
    }
    let _ = writeln!(text, "Served at: {:?}", channel.endpoint);
    for address in &channel.addresses {
        let _ = writeln!(text, "  at address {address}");
    }
    for ca in &channel.ca {
        let _ = writeln!(
            text,
            "  under CA certificate {}",
            hex(&rtk_crypto::sha256(ca))
        );
    }
    let _ = match &channel.installer_artifact {
        Some(artifact) => writeln!(
            text,
            "Accepts nothing older than: {}",
            artifact.version.saturating_add(1)
        ),
        None => writeln!(text, "Accepts any version at first"),
    };
    Ok(text)
}

/// What a publication put in the output directory.
#[derive(Debug, Serialize)]
pub struct Published {
    pub artifact: ReleaseArtifact,
    pub log_size: u64,
}

/// Log a new release or change of signers, if any is given, and write `package.rce` (what
/// `rtkd release-update` fetches) and `release.rce` (the record beside a package handed over as a
/// file) with a freshly witnessed head. Installations refuse a head older than the channel's
/// staleness bound, so this runs again without a release well within it. A run that was
/// interrupted, or found too few witnesses, is completed by the next one.
pub async fn publish(
    state: &Path,
    configuration: &Path,
    network: WitnessNetwork,
    release: Option<(Vec<u8>, Vec<SignedRelease>)>,
    rotation: Vec<SignedRotation>,
    conformance: Option<ConformanceRecord>,
    output: &Path,
) -> Result<Published> {
    let pool = crate::custody::pool()?;
    let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
    let configuration: ReleaseConfiguration = read(configuration)?;
    let trust = configuration.trust.clone();
    let directory = line(state, &trust.origin)?;
    let kept = directory.join(crate::release::CONFORMANCE);
    let now = clock.now();
    let (log, heads, checkpoint, index, current, history) = pool
        .submit({
            let (trust, state, directory) = (trust.clone(), state.to_owned(), directory.clone());
            move || -> Result<_> {
                let key = own_log_key(&state, &trust)?;
                let (current, history) = accept(&directory, &trust, release, rotation, now)?;
                let (log, heads, index) = append(&directory, &trust.origin, &current, now)?;
                let checkpoint = log.checkpoint(&key).map_err(domain)?;
                Ok((log, heads, checkpoint, index, current, history))
            }
        })
        .map_err(domain)?
        .await
        .map_err(domain)??;

    let (log, checkpoint) =
        cosign(network, &trust, &trust.log_key, log, checkpoint, &clock).await?;

    let output = output.to_owned();
    let now = clock.now();
    pool.submit(move || {
        let log = log
            .lock()
            .map_err(|_| Error::refused(Outcome::Failed, "release log lock"))?;
        let log_size = checkpoint.head().size;
        let leaf = ReleaseLogLeaf {
            artifact: current.artifact.clone(),
            logged_at: index.1,
        }
        .encode()
        .map_err(domain)?;
        let record = ReleaseRecord {
            update: ReleaseUpdate {
                artifact: current.artifact.clone(),
                signatures: current.signatures,
                log_leaf: leaf,
                log_index: index.0,
                inclusion_proof: log.inclusion(index.0).map_err(domain)?,
                checkpoint,
                consistency_proof: Vec::new(),
                downgrade: current.downgrade,
            },
            rotations: history.rotations,
            trust_changes: history.trust_changes,
            consistency: consistency_proofs(&log, &heads)?,
        };
        // Exactly the rule an installation applies, on what it will be given: a new one, and one
        // that has the trust this line began with.
        let scratch = tempfile::tempdir()?;
        for (name, first) in [
            ("new.db", &trust),
            (
                "first.db",
                record
                    .trust_changes
                    .first()
                    .map_or(&trust, |change| &change.previous),
            ),
        ] {
            let mut channel =
                ReleaseChannel::open(scratch.path().join(name), first.clone()).map_err(domain)?;
            crate::release::accept(&mut channel, &trust, &record, &current.bytes, now)?;
        }

        // Witnessing the same release again keeps the record that came with it.
        let conformance = match conformance {
            Some(record) => {
                record
                    .check(
                        rtk_custodian::CONFINEMENT,
                        current.artifact.digest,
                        &trust.signers,
                    )
                    .map_err(|_| {
                        Error::denied(
                            "the conformance record is not the signers' of this release on an ordinary Linux install",
                        )
                    })?;
                write(
                    &directory,
                    crate::release::CONFORMANCE,
                    &rtk_codec::to_vec(&record).map_err(domain)?,
                )?;
                Some(record)
            }
            None if kept.is_file() => Some(read::<ConformanceRecord>(&kept)?)
                .filter(|record| record.conformance.sha256 == current.artifact.digest),
            None => None,
        };
        let package = rtk_codec::to_vec(&ReleasePackage {
            conformance,
            update: record.update.clone(),
            rotations: record.rotations.clone(),
            trust_changes: record.trust_changes.clone(),
            consistency: record.consistency.clone(),
            artifact: current.bytes,
        })
        .map_err(domain)?;
        if package.len() > MAX_PACKAGE {
            return Err(Error::refused(
                Outcome::Overloaded,
                "release package exceeds what installations download",
            ));
        }
        std::fs::create_dir_all(&output)?;
        write(&output, "package.rce", &package)?;
        write(
            &output,
            "release.rce",
            &rtk_codec::to_vec(&record).map_err(domain)?,
        )?;
        Ok(Published {
            artifact: current.artifact,
            log_size,
        })
    })
    .map_err(domain)?
    .await
    .map_err(domain)?
}

/// Every change that installations of this line may still have to follow.
struct History {
    rotations: Rotations,
    trust_changes: Vec<TrustChange>,
}
impl History {
    fn read(directory: &Path) -> Result<Self> {
        Ok(Self {
            rotations: stored(directory, ROTATIONS)?.unwrap_or_default(),
            trust_changes: stored(directory, TRUST_CHANGES)?.unwrap_or_default(),
        })
    }
}

/// The broker operator gives only this public digest to the release desk (§3.8).
pub fn operator_digest(config: &Path) -> Result<String> {
    let config = rtk_broker::config::BrokerConfig::load(config).map_err(domain)?;
    let digest = rtk_broker::operator_statement(&config.operator)
        .digest()
        .map_err(domain)?;
    Ok(data_encoding::HEXLOWER.encode(&digest))
}

/// Append the statement alongside releases and obtain the same witness quorum (§3.8).
pub async fn publish_operator(
    state: &Path,
    configuration: &Path,
    network: WitnessNetwork,
    digest: &str,
    output: &Path,
) -> Result<()> {
    let digest: [u8; 32] = data_encoding::HEXLOWER
        .decode(digest.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Error::malformed("operator digest"))?;
    let configuration: ReleaseConfiguration = read(configuration)?;
    let trust = configuration.trust;
    check_trust(&trust)?;
    let directory = line(state, &trust.origin)?;
    let key = own_log_key(state, &trust)?;
    let (mut log, heads, last) = replay(&directory, &trust.origin)?;
    let mut leaves = Vec::new();
    rtk_kt::LogStore::visit_leaves(
        &SqliteStore::open(directory.join("log.db")).map_err(domain)?,
        &trust.origin,
        &mut |leaf| {
            leaves.push(leaf.to_vec());
            Ok(())
        },
    )
    .map_err(domain)?;
    let log_index = if last.as_deref() == Some(digest.as_slice()) {
        log.head().size - 1
    } else {
        log.append(digest.to_vec()).map_err(domain)?
    };
    let checkpoint = log.checkpoint(&key).map_err(domain)?;
    let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
    let (log, checkpoint) =
        cosign(network, &trust, &trust.log_key, log, checkpoint, &clock).await?;
    let log = log
        .lock()
        .map_err(|_| Error::refused(Outcome::Failed, "release log lock"))?;
    let release = rtk_broker::OperatorRelease {
        inclusion: rtk_broker::OperatorInclusion {
            origin: trust.origin,
            checkpoint,
            log_index,
            inclusion_proof: log.inclusion(log_index).map_err(domain)?,
        },
        consistency: consistency_proofs(&log, &heads)?,
        earlier: rtk_broker::earlier_entries(&log, &leaves, log_index).map_err(domain)?,
    };
    std::fs::write(output, rtk_codec::to_vec(&release).map_err(domain)?)?;
    Ok(())
}

/// Sign, as a release signer, that the harness in `listing` passed the tier C suite in the
/// environment it names (PRD §17.1, §25 E2). `artifact` is the harness this signer tested.
pub fn sign_listing(
    state: &Path,
    listing: rtk_adapters::pty::TierCListing,
    artifact: &Path,
) -> Result<SignedListing> {
    listing.verify_artifact(artifact).map_err(domain)?;
    let signature = listing
        .statement()
        .map_err(domain)?
        .sign(&signer(state)?)
        .map_err(domain)?;
    Ok(SignedListing { listing, signature })
}

/// Log a listing the signers in force signed, and write the record a daemon takes. Run again with
/// the same signatures it only has the witnesses confirm the log once more: a record is taken for
/// as long as the channel lets a witnessed head count.
pub async fn log_listing(
    state: &Path,
    configuration: &Path,
    network: WitnessNetwork,
    parts: Vec<SignedListing>,
    output: &Path,
) -> Result<()> {
    let trust = read::<ReleaseConfiguration>(configuration)?.trust;
    check_trust(&trust)?;
    let listing = parts
        .first()
        .ok_or_else(|| Error::malformed("a listing without signatures"))?
        .listing
        .clone();
    if parts.iter().any(|part| part.listing != listing) {
        return Err(Error::malformed("signatures for different listings"));
    }
    let signatures: Vec<_> = parts.into_iter().map(|part| part.signature).collect();
    let statement = listing.statement().map_err(domain)?;
    let directory = line(state, &trust.origin)?;
    // An installation takes a release only from the end of its log.
    if stored::<Current>(&directory, CURRENT)?.is_some() {
        return Err(Error::denied(
            "listings need a line of their own, which releases no package",
        ));
    }
    let rotations = History::read(&directory)?.rotations;
    let signers = in_force(&trust.signers, &rotations)?;
    statement.verify(&signers, &signatures).map_err(domain)?;
    let leaf = statement.digest().map_err(domain)?.to_vec();
    let key = own_log_key(state, &trust)?;
    let (mut log, _, _) = replay(&directory, &trust.origin)?;
    let log_index = match entry(&directory, &trust.origin, &leaf)? {
        Some(index) => index,
        None => log.append(leaf.clone()).map_err(domain)?,
    };
    let checkpoint = log.checkpoint(&key).map_err(domain)?;
    let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
    let (log, checkpoint) =
        cosign(network, &trust, &trust.log_key, log, checkpoint, &clock).await?;
    let inclusion_proof = log
        .lock()
        .map_err(|_| Error::refused(Outcome::Failed, "release log lock"))?
        .inclusion(log_index)
        .map_err(domain)?;
    let release = rtk_kt::TestedListing {
        component: statement.component,
        build_digest: statement.build_digest,
        envelope_digest: statement.envelope_digest,
        hosted: statement.hosted,
        last_pass: statement.last_pass,
        signatures,
        log_leaf: leaf,
        log_index,
        inclusion_proof,
        checkpoint,
    };
    // Exactly the rule a daemon applies.
    release
        .verify(
            &signers,
            &trust.witnesses,
            clock.now(),
            trust.max_staleness,
            &trust.origin,
            &trust.log_key,
        )
        .map_err(domain)?;
    let record = ListingRecord {
        listing,
        release,
        rotations,
    };
    std::fs::write(output, rtk_codec::to_vec(&record).map_err(domain)?)?;
    Ok(())
}

/// Where the log at `directory` has `leaf`.
fn entry(directory: &Path, origin: &str, leaf: &[u8]) -> Result<Option<u64>> {
    use rtk_kt::LogStore;
    let (mut at, mut found) = (0, None);
    SqliteStore::open(directory.join("log.db"))
        .map_err(domain)?
        .visit_leaves(origin, &mut |held| {
            if held == leaf {
                found.get_or_insert(at);
            }
            at += 1;
            Ok(())
        })
        .map_err(domain)?;
    Ok(found)
}

fn consistency_proofs(
    log: &RecordLog<SqliteStore>,
    heads: &[LogHead],
) -> Result<std::collections::BTreeMap<u64, Vec<u8>>> {
    heads
        .iter()
        .map(|head| Ok((head.size, log.consistency(head)?)))
        .collect::<std::result::Result<_, rtk_kt::KtError>>()
        .map_err(domain)
}

/// This operator's key of the log that `trust` names.
fn own_log_key(state: &Path, trust: &ReleaseTrust) -> Result<TransparencySigningKey> {
    let (public, _) = log_key(state, &trust.origin, None)?;
    if public != trust.log_key {
        return Err(Error::denied("this log's key is not the channel's"));
    }
    log_signer(state, &trust.origin)
}

/// Have the witnesses of `trust` co-sign `checkpoint` of `log`, whose key is `log_key`.
async fn cosign(
    network: WitnessNetwork,
    trust: &ReleaseTrust,
    log_key: &TransparencyPublicKey,
    log: RecordLog<SqliteStore>,
    checkpoint: rtk_kt::CheckpointNote,
    clock: &Arc<dyn Clock>,
) -> Result<(Arc<Mutex<RecordLog<SqliteStore>>>, rtk_kt::CheckpointNote)> {
    let endpoints = trust
        .witnesses
        .witnesses
        .iter()
        .map(|witness| witness.cosigning_endpoint.clone())
        .collect::<Vec<_>>();
    let network =
        rtk_broker::witnessing::network(&network, &endpoints, clock.clone()).map_err(domain)?;
    let log = Arc::new(Mutex::new(log));
    let checkpoint = rtk_broker::witnessing::cosign(
        &network,
        &trust.witnesses,
        log_key,
        checkpoint,
        || clock.now(),
        || Ok(()),
        |old| {
            let log = log.clone();
            async move {
                Ok(log
                    .lock()
                    .map_err(|_| rtk_broker::BrokerError::refused(Outcome::Failed))?
                    .consistency(&old)?)
            }
        },
    )
    .await
    .map_err(domain)?;
    Ok((log, checkpoint))
}

/// Log the change of trust that the signers in force signed, have the witnesses it replaces
/// co-sign it, and keep it for every later [`publish`] (§7.8, §25 A2). `state` holds the next log.
/// Where that is a new one, `previous_state` holds the log given up, or a copy of its
/// `release-lines`: what is taken from it is public, and is checked again.
///
/// Run again it adds signatures to a change that is kept, which a change of signers can require.
/// With `active_channel`, repair only that line's copy of a previously logged change.
pub async fn change_trust(
    state: &Path,
    previous_state: Option<&Path>,
    active_channel: Option<&Path>,
    network: WitnessNetwork,
    parts: Vec<SignedTrustChange>,
) -> Result<()> {
    let first = parts
        .first()
        .ok_or_else(|| Error::malformed("a change of trust without signatures"))?;
    let (previous, next) = (first.previous.clone(), first.next.clone());
    if parts
        .iter()
        .any(|part| part.previous != previous || part.next != next || part.reviews != first.reviews)
    {
        return Err(Error::malformed(
            "signatures for different changes of trust",
        ));
    }
    check_trust(&next)?;
    let reviews = first.reviews.clone();
    let mut signatures: Vec<_> = parts.into_iter().map(|part| part.signature).collect();
    let active = active_channel
        .map(read::<ReleaseConfiguration>)
        .transpose()?;
    let directory = match &active {
        Some(channel) => line_path(state, &channel.trust.origin),
        None => line(state, &next.origin)?,
    };
    let mut history = History::read(&directory)?;
    if let Some(channel) = &active {
        if history.trust_changes.last().map(|change| &change.next) != Some(&channel.trust) {
            return Err(Error::denied(
                "the selected channel does not match the saved history",
            ));
        }
    } else if history.trust_changes.is_empty() && history.rotations.is_empty() {
        // The line goes on from the log that is given up. Without it, changes that installations
        // still have to follow would be lost.
        let before = line_path(previous_state.unwrap_or(state), &previous.origin);
        if !before.join("log.db").is_file() {
            return Err(Error::refused(
                Outcome::NotFound,
                "the log that is given up; name the state directory that holds its `release-lines`",
            ));
        }
        history = History::read(&before)?;
    }
    let signers = in_force(&previous.signers, &history.rotations)?;
    let kept = history
        .trust_changes
        .iter_mut()
        .find(|change| change.previous == previous && change.next == next);
    let known = kept.is_some();
    if let Some(change) = kept {
        signatures.retain(|signature| !change.signatures.contains(signature));
        change.signatures.append(&mut signatures);
        change.reviews = reviews;
        change
            .verify(&signers, rtk_env::SystemClock.now())
            .map_err(domain)?;
    } else {
        if active.is_some() {
            return Err(Error::denied(
                "the selected channel has no such change of trust",
            ));
        }
        if history
            .trust_changes
            .last()
            .is_some_and(|change| change.next != previous)
        {
            return Err(Error::denied(
                "the change does not start from the trust in force",
            ));
        }
        TrustChange::verify_signatures(&previous, &next, &signatures, &signers).map_err(domain)?;
        TrustChange::verify_new_witnesses(
            &previous,
            &next,
            &reviews,
            &signers,
            rtk_env::SystemClock.now(),
        )
        .map_err(domain)?;
        let key = own_log_key(state, &next)?;
        let leaf = TrustChange::leaf(&previous, &next).map_err(domain)?;
        let (mut log, _, last) = replay(&directory, &next.origin)?;
        let log_index = if last.as_ref() == Some(&leaf) {
            log.head().size - 1
        } else {
            log.append(leaf).map_err(domain)?
        };
        let checkpoint = log.checkpoint(&key).map_err(domain)?;
        let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
        let (log, checkpoint) =
            cosign(network, &previous, &next.log_key, log, checkpoint, &clock).await?;
        let change = TrustChange {
            reviews,
            inclusion_proof: log
                .lock()
                .map_err(|_| Error::refused(Outcome::Failed, "release log lock"))?
                .inclusion(log_index)
                .map_err(domain)?,
            previous,
            next,
            signatures,
            log_index,
            checkpoint,
        };
        change.verify(&signers, clock.now()).map_err(domain)?;
        history.trust_changes.push(change);
    }
    if !known {
        write(
            &directory,
            ROTATIONS,
            &rtk_codec::to_vec(&history.rotations).map_err(domain)?,
        )?;
    }
    write(
        &directory,
        TRUST_CHANGES,
        &rtk_codec::to_vec(&history.trust_changes).map_err(domain)?,
    )
}

/// Check what was handed over against the signers in force and keep it. Nothing the threshold did
/// not sign is kept, and so nothing of the kind is ever logged.
fn accept(
    directory: &Path,
    trust: &ReleaseTrust,
    release: Option<(Vec<u8>, Vec<SignedRelease>)>,
    rotation: Vec<SignedRotation>,
    now: Timestamp,
) -> Result<(Current, History)> {
    let History {
        mut rotations,
        trust_changes,
    } = History::read(directory)?;
    if trust_changes
        .last()
        .is_some_and(|change| change.next != *trust)
    {
        return Err(Error::denied(
            "the trust of this channel file was replaced; publish with the file that replaced it",
        ));
    }
    let changed = !rotation.is_empty();
    if let Some(first) = rotation.first() {
        if rotation.iter().any(|part| part.next != first.next) {
            return Err(Error::malformed("signatures for different signer changes"));
        }
        // The same command run again after an interruption adds nothing.
        let next = first.next.clone();
        if rotations.last().is_none_or(|(last, _)| *last != next) {
            rotations.push((
                next,
                rotation.into_iter().map(|part| part.signature).collect(),
            ));
        }
    }
    let signers = in_force(&trust.signers, &rotations)?;
    // Installations count only the signers in force, for an earlier change as well.
    for change in &trust_changes {
        change.verify(&signers, now)
        .map_err(|_| {
            Error::denied(
                "an earlier change of trust or its witness reviews failed verification; repair it with `change-trust` first",
            )
        })?;
    }

    let fresh = release.is_some();
    let previous: Option<Current> = stored(directory, CURRENT)?;
    let current = match release {
        None => previous
            .clone()
            .ok_or_else(|| Error::refused(Outcome::NotFound, "a release to serve"))?,
        Some((bytes, parts)) => current(bytes, parts)?,
    };
    signers
        .verify_release(&trust.origin, &current.artifact, &current.signatures)
        .map_err(domain)?;
    if let Some(statement) = &current.downgrade {
        statement.verify(&signers, &trust.origin).map_err(domain)?;
    }
    // As installations judge it: a downgrade withdrew every version up to the one it names.
    if let Some(previous) = &previous
        && current.artifact != previous.artifact
    {
        let withdrawn = previous.downgrade.as_ref().map_or(0, |d| d.from_version);
        let newest = previous.artifact.version.max(withdrawn);
        if current.artifact.version == previous.artifact.version
            || current.artifact.version <= newest
                && current
                    .downgrade
                    .as_ref()
                    .is_none_or(|statement| statement.from_version < newest)
        {
            return Err(Error::denied(
                "a version up to the newest needs a downgrade statement from it",
            ));
        }
    }
    if changed {
        write(
            directory,
            ROTATIONS,
            &rtk_codec::to_vec(&rotations).map_err(domain)?,
        )?;
    }
    if fresh {
        write(
            directory,
            CURRENT,
            &rtk_codec::to_vec(&current).map_err(domain)?,
        )?;
    }
    Ok((
        current,
        History {
            rotations,
            trust_changes,
        },
    ))
}

/// Join the signers' parts, which must all be about exactly these bytes.
fn current(bytes: Vec<u8>, parts: Vec<SignedRelease>) -> Result<Current> {
    let first = parts
        .first()
        .ok_or_else(|| Error::malformed("a release without signatures"))?;
    let artifact = first.artifact.clone();
    let from = first.downgrade.as_ref().map(|(from, _)| *from);
    if artifact.digest != rtk_crypto::sha256(&bytes)
        || parts.iter().any(|part| {
            part.artifact != artifact || part.downgrade.as_ref().map(|(from, _)| *from) != from
        })
    {
        return Err(Error::denied("a signature is about another release"));
    }
    Ok(Current {
        downgrade: from.map(|from_version| DowngradeStatement {
            from_version,
            to_version: artifact.version,
            digest: artifact.digest,
            signatures: parts
                .iter()
                .filter_map(|part| {
                    part.downgrade
                        .as_ref()
                        .map(|(_, signature)| signature.clone())
                })
                .collect(),
        }),
        signatures: parts.into_iter().map(|part| part.signature).collect(),
        artifact,
        bytes,
    })
}

/// Open the log with `current` as its last entry, adding it where it is not. Returns every head
/// an installation may have seen, and the entry's index and time.
#[allow(clippy::type_complexity)]
fn append(
    directory: &Path,
    origin: &str,
    current: &Current,
    now: rtk_types::Timestamp,
) -> Result<(
    RecordLog<SqliteStore>,
    Vec<LogHead>,
    (u64, rtk_types::Timestamp),
)> {
    let (mut log, heads, last) = replay(directory, origin)?;
    // An entry of another kind can be a trust change or operator statement.
    let last = last.and_then(|leaf| rtk_codec::from_slice::<ReleaseLogLeaf>(&leaf).ok());
    let entry = match last {
        Some(last) if last.artifact == current.artifact => (log.head().size - 1, last.logged_at),
        _ => {
            let leaf = ReleaseLogLeaf {
                artifact: current.artifact.clone(),
                logged_at: now,
            };
            (
                log.append(leaf.encode().map_err(domain)?).map_err(domain)?,
                now,
            )
        }
    };
    Ok((log, heads, entry))
}

/// Open the log, with every head it ever had and its last entry.
#[allow(clippy::type_complexity)]
fn replay(
    directory: &Path,
    origin: &str,
) -> Result<(RecordLog<SqliteStore>, Vec<LogHead>, Option<Vec<u8>>)> {
    use rtk_kt::LogStore;
    let store = SqliteStore::open(directory.join("log.db")).map_err(domain)?;
    let mut replay = RecordLog::open(origin.to_owned(), MemoryStore::new()).map_err(domain)?;
    let mut heads = Vec::new();
    let mut last = None;
    store
        .visit_leaves(origin, &mut |leaf| {
            replay.append(leaf.to_vec())?;
            heads.push(replay.head());
            last = Some(leaf.to_vec());
            Ok(())
        })
        .map_err(domain)?;
    let log = RecordLog::open(origin.to_owned(), store).map_err(domain)?;
    Ok((log, heads, last))
}

fn stored<T: Serialize + DeserializeOwned>(directory: &Path, name: &str) -> Result<Option<T>> {
    let path = directory.join(name);
    if path.try_exists()? {
        read(&path).map(Some)
    } else {
        Ok(None)
    }
}
fn read<T: Serialize + DeserializeOwned>(path: &Path) -> Result<T> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_PACKAGE as u64 + 1)
        .read_to_end(&mut bytes)?;
    rtk_codec::from_slice_with_limits(
        &bytes,
        rtk_codec::Limits {
            max_size: MAX_PACKAGE,
            max_depth: 32,
            max_seq_len: MAX_PACKAGE,
        },
    )
    .map_err(|_| Error::malformed("release desk file"))
}
fn write(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut pending = tempfile::NamedTempFile::new_in(directory)?;
    pending.write_all(bytes)?;
    pending.as_file().sync_all()?;
    pending
        .persist(directory.join(name))
        .map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// Installer input for the evidence operation (§23.2).
#[derive(Serialize, Deserialize)]
pub struct SignedEvidence {
    pub manifest: rtk_labels::EvidenceManifest,
}

/// Join what the signers signed of one evidence manifest (PRD §7.8: k of n). Each part is the
/// output of [`sign_evidence`]; parts that say different things are refused, and so is a result
/// that the signers in force would not believe.
pub fn join_evidence(
    signers: &rtk_kt::ReleaseSignerSet,
    parts: Vec<SignedEvidence>,
) -> Result<SignedEvidence> {
    let mut parts = parts.into_iter();
    let mut whole = parts
        .next()
        .ok_or_else(|| Error::malformed("no signed evidence was given"))?;
    for part in parts {
        whole.manifest.cosign(part.manifest).map_err(domain)?;
    }
    let (build, configuration) = (whole.manifest.build_hash, &whole.manifest.configuration);
    whole
        .manifest
        .verify_threshold(
            &signers.keys,
            usize::from(signers.threshold),
            &build,
            configuration,
        )
        .map_err(domain)?;
    Ok(whole)
}

/// Promote only a file the signer inspected independently. The ephemeral collector key
/// checks integrity and cannot authorize release evidence or external reviews.
pub fn sign_evidence(
    state: &Path,
    binary: &Path,
    configuration: &str,
    collector: &Path,
    sha256: &str,
    reviews: Option<(&Path, &str)>,
) -> Result<SignedEvidence> {
    use std::io::Read;
    #[derive(Deserialize)]
    struct Collected {
        manifest: rtk_labels::EvidenceManifest,
        verification_key: VerifyingKey,
    }
    fn checked(path: &Path, expected: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(rtk_api::dto::MAX_JSON_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > rtk_api::dto::MAX_JSON_BYTES {
            return Err(Error::malformed("evidence file size"));
        }
        if data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&bytes)) != expected {
            return Err(Error::refused(
                Outcome::SignatureInvalid,
                "evidence file digest",
            ));
        }
        Ok(bytes)
    }
    if configuration.trim().is_empty() {
        return Err(Error::malformed("evidence configuration"));
    }
    let bytes = checked(collector, sha256)?;
    let Collected {
        mut manifest,
        verification_key,
    } = serde_json::from_slice(&bytes).map_err(|_| Error::malformed("collector file"))?;
    let build = crate::process::file_digest(std::fs::File::open(binary)?)?;
    manifest
        .verify(&verification_key, &build, configuration)
        .map_err(domain)?;
    if manifest
        .results
        .iter()
        .any(rtk_labels::evidence::ResultRecord::requires_review_authority)
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "review in test results",
        ));
    }
    if let Some((path, digest)) = reviews {
        use rtk_labels::evidence::{EvidenceKind, EvidenceRun, ResultRecord, ResultTarget};
        let runs: Vec<EvidenceRun> = serde_json::from_slice(&checked(path, digest)?)
            .map_err(|_| Error::malformed("independent review records"))?;
        let now = rtk_env::SystemClock.now();
        let mut records = manifest.results;
        for (index, run) in runs.into_iter().enumerate() {
            let inventory = matches!(&run.kind, EvidenceKind::Interoperability { implementations, required_implementations }
                if implementations.is_empty() && !required_implementations.is_empty());
            if !(inventory || matches!(run.kind, EvidenceKind::IndependentReview { .. }))
                || !matches!(run.target, ResultTarget::Capability(_))
                || run.completed_at > now
            {
                return Err(Error::malformed("independent review context"));
            }
            records.push(
                ResultRecord::from_artifact(
                    format!("review-{digest}-{index}"),
                    &rtk_codec::to_vec(&run).map_err(domain)?,
                )
                .map_err(domain)?,
            );
        }
        manifest = rtk_labels::EvidenceManifest::from_results(build, configuration, records)
            .map_err(domain)?;
    }
    let key = signer(state)?;
    manifest.signature = None;
    manifest.signature = Some(
        key.sign(
            rtk_crypto::StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
            &manifest,
        )
        .map_err(domain)?,
    );
    manifest
        .verify(&key.verifying_key(), &build, configuration)
        .map_err(domain)?;
    Ok(SignedEvidence { manifest })
}
