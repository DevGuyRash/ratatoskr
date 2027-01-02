//! A custodian on a machine of its own (PRD §17.5 "Any platform, remote custodian", §7.11 SC-1):
//! what its operator runs there, and how one daemon elsewhere is connected to it.
//!
//! Nothing connects the two machines before both sides know each other's keys, so each step's
//! result is text a person carries over, and a code to compare. None of it is secret.
//!
//! 1. On the custodian's machine, [`init`] makes the custodian and its TLS keys.
//! 2. On the agent's machine, [`request`] makes the daemon's client key.
//! 3. On the custodian's machine, [`admit`] admits that key and answers with the custodian's
//!    address and keys. A custodian serves one daemon.
//! 4. The infrastructure authority uses [`endorse`] after checking physical control.
//! 5. The custodian operator uses [`place`] and [`trust`] to install the declaration and pins.
//! 6. On the agent's machine, [`connect`] configures the daemon from the approved answer.
//!
//! [`serve`] answers the use API and runs a separate local ingest listener for
//! `rtk secret put --entry` (§7.11). The class it states is SC-1. It
//! is in force only while the release signers' record covers this build, the daemon has read the
//! statement's digest in its principal's KT entry, and the daemon runs on another machine.
//! A separate infrastructure authority signs the physical control declaration. This evidence
//! is declared, never a hardware attestation.
mod key_source;
use super::{Opened, REMOTE, domain, open_role, recorded};
use crate::{
    Error, Result,
    second_device::{parse, print, read, text},
};
pub use key_source::KeySource;
use rtk_custodian::protocol::CustodianIdentity;
use rtk_env::log::{Step, note};
use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
use rtk_sdk::installation::ConformanceRecord;
use rtk_types::{CustodianClass, HasOutcome, Outcome};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// This module's files, in the custodian's state directory and in the daemon's.
const DIRECTORY: &str = "remote-custodian";
const HOST: &str = "host.rce";
const CLIENT: &str = "client.der";
const CLIENT_KEY: &str = "client.key";
const AUTHORITY: &str = "authority.der";
/// The active server key, and the one its clients already accept in its place.
const SERVER: [&str; 2] = ["server", "server-next"];
const RELEASE_TRUST: &str = "release-trust.rce";
const CONFORMANCE: &str = "conformance.rce";
const BRIDGE: &str = "bridge.rce";

/// Where the custodian is served, as its operator set it up.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Host {
    key_source: KeySource,
    url: String,
    addresses: Vec<IpAddr>,
    listen: SocketAddr,
    identity: CustodianIdentity,
    /// It serves a bridge, whose secrets have bound uses only (§17.5, §17.6).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    bridge: bool,
}

/// The daemon's client certificate, which it signed itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Request {
    #[serde(with = "serde_bytes")]
    certificate: Vec<u8>,
}

/// What a daemon needs to reach the custodian and to know that it did.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Grant {
    pair: rtk_custodian::Placement,
    ownership: Option<rtk_custodian::Ownership>,
    url: String,
    addresses: Vec<IpAddr>,
    #[serde(with = "serde_bytes")]
    authority: Vec<u8>,
    pins: Vec<[u8; 32]>,
    identity: CustodianIdentity,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    bridge: bool,
}

/// What a person compares between the two screens: 80 bits, so that no other text can be made to
/// have the same one.
fn code<T: Serialize>(document: &T) -> Result<String> {
    let digest = rtk_proto::tagged_digest("ratatoskr.daemon.remote-custodian-code/1", document)
        .map_err(domain)?;
    let text = data_encoding::BASE32_NOPAD
        .encode(&digest[..10])
        .to_lowercase();
    Ok(text
        .as_bytes()
        .chunks(4)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("-"))
}

fn show<T: Serialize>(document: &T, next: &str) -> Result<()> {
    print(&serde_json::json!({
        "handover": text(document)?, "code": code(document)?, "next": next,
    }))
}

/// The document a person carried here, if its code is the one they read on the other screen.
async fn carried<T: Serialize + DeserializeOwned>(typed: &str, what: &'static str) -> Result<T> {
    let document: T = parse(&read().await?, what)?;
    let plain = |code: &str| code.replace('-', "").trim().to_lowercase();
    if plain(typed) != plain(&code(&document)?) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the code is not this text's; compare it with the other machine's screen",
        ));
    }
    Ok(document)
}

fn directory(state: &Path) -> PathBuf {
    state.join(DIRECTORY)
}

/// Write a file only this user reads, in place of any other.
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| Error::malformed("remote custodian file"))?;
    rtk_ipc::ensure_secure_socket_dir(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

fn load<T: Serialize + DeserializeOwned>(path: &Path, what: &'static str) -> Result<T> {
    rtk_codec::from_slice(&std::fs::read(path)?).map_err(Error::unreadable(what))
}

fn certificate(_: rcgen::Error) -> Error {
    note!(
        Error,
        Step::Tls,
        "the remote custodian's certificate could not be made",
        outcome = Outcome::Failed
    );
    Error::refused(Outcome::Failed, "remote custodian certificate")
}

/// A certificate's parameters: its keys are pinned, so it outlives them.
fn parameters(name: &str) -> Result<rcgen::CertificateParams> {
    let mut parameters =
        rcgen::CertificateParams::new(vec![name.to_owned()]).map_err(certificate)?;
    parameters
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    parameters.not_before = rcgen::date_time_ymd(2025, 1, 1);
    parameters.not_after = rcgen::date_time_ymd(2055, 1, 1);
    Ok(parameters)
}

fn pin(der: &[u8]) -> Result<SpkiPin> {
    SpkiPin::from_certificate(der).map_err(domain)
}

fn identity(certificate: &Path, key: &Path) -> Result<TlsIdentity> {
    TlsIdentity::from_pkcs8(
        vec![std::fs::read(certificate)?.into()],
        Zeroizing::new(std::fs::read(key)?),
    )
    .map_err(domain)
}

/// On the custodian's machine: make the custodian, whose use API is served at `url`. One for a
/// `bridge` takes bound uses only, for as long as it exists.
#[allow(clippy::too_many_arguments)] // Each is one option of the command.
pub async fn init(
    state: &Path,
    url: &str,
    addresses: Vec<IpAddr>,
    listen: Option<SocketAddr>,
    release_trust: Option<&Path>,
    conformance: Option<&Path>,
    key_source: KeySource,
    bridge: bool,
) -> Result<()> {
    super::entry_socket(state)?;
    let files = directory(state);
    if state.join("endpoint.db").try_exists()? {
        return Err(Error::denied(
            "this directory belongs to a daemon; give the custodian its own, on another machine",
        ));
    }
    rtk_ipc::ensure_secure_socket_dir(state)?;
    rtk_ipc::ensure_secure_socket_dir(&files)?;
    let setup = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(files.join("init.lock"))?;
    setup
        .try_lock()
        .map_err(|_| Error::denied("another custodian setup is running"))?;
    if files.join(HOST).try_exists()? {
        return Err(Error::denied("this custodian is already set up"));
    }
    let store = state.join("custodian");
    let pending = store.join(super::RESTORE_FILE);
    let restoring = files.join("restoring.rce");
    let resume = restoring.try_exists()?;
    if store.try_exists()? && !resume && !pending.try_exists()? {
        return Err(Error::denied(
            "give this custodian a new directory without another key store",
        ));
    }
    let destination = rtk_net::Destination::parse(url).map_err(domain)?;
    if destination.protocol() != rtk_net::Protocol::Https
        || addresses.is_empty()
        || addresses.len() > 8
    {
        return Err(Error::malformed("the custodian's https URL and addresses"));
    }
    // The token challenge includes the TLS authority. Keep it across every retry,
    // including a crash after adoption removes restore.rce but before host.rce exists.
    let expected = if resume {
        let (original, source, key): (String, String, [u8; 32]) =
            load(&restoring, "pending custodian setup")?;
        if original != url || source != key_source.name() {
            return Err(Error::denied(
                "repeat init with the original URL and key source",
            ));
        }
        Some(key)
    } else {
        issue_server_keys(&files, url)?;
        if pending.try_exists()? {
            let backup: rtk_custodian::backup::RestoredCustody =
                load(&pending, "restored custody backup")?;
            let key = backup.custodian().to_bytes();
            write(
                &restoring,
                &rtk_codec::to_vec(&(url, key_source.name(), key)).map_err(domain)?,
            )?;
            Some(key)
        } else {
            None
        }
    };
    keep_records(&files, release_trust, conformance)?;
    if expected.is_some() && !store.join("keys.rce").try_exists()? {
        return Err(Error::denied("the restored custodian key store is missing"));
    }
    let mut external = key_source.unlock(&files).await?;
    if expected.is_some()
        && let Some(secret) = external.take()
    {
        external = Some(
            super::pool()?
                .submit(move || move_store(&store, secret))
                .map_err(domain)?
                .await
                .map_err(domain)??,
        );
    }
    let opened = open(state, external, CancellationToken::new()).await?;
    if expected.is_some_and(|key| key != opened.info.identity.custodian_key.to_bytes()) {
        return Err(Error::denied(
            "the store does not match the restored custodian",
        ));
    }
    let host = Host {
        key_source,
        url: url.to_owned(),
        listen: listen.unwrap_or_else(|| {
            // Not every platform takes IPv4 connections on the IPv6 wildcard.
            let every = if addresses.iter().any(IpAddr::is_ipv6) {
                IpAddr::from(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::from(std::net::Ipv4Addr::UNSPECIFIED)
            };
            SocketAddr::new(every, destination.port())
        }),
        addresses,
        identity: opened.info.identity,
        bridge,
    };
    // Last: without it nothing here counts as set up.
    write(
        &files.join(HOST),
        &rtk_codec::to_vec(&host).map_err(domain)?,
    )?;
    if expected.is_some() {
        std::fs::remove_file(restoring)?;
    }
    status(state)
}

fn issue_server_keys(files: &Path, url: &str) -> Result<()> {
    let name = url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .ok_or_else(|| Error::malformed("the custodian's host name"))?;
    let name = name.trim_matches(['[', ']']).to_owned();

    // The authority signs these two server keys and is then gone: another server key means
    // connecting the daemon again.
    let authority_key = rcgen::KeyPair::generate().map_err(certificate)?;
    let mut authority = parameters("Ratatoskr remote custodian")?;
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    authority.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let authority_certificate = authority.self_signed(&authority_key).map_err(certificate)?;
    let issuer = rcgen::Issuer::new(authority, authority_key);
    for server in SERVER {
        let key = rcgen::KeyPair::generate().map_err(certificate)?;
        let mut leaf = parameters(&name)?;
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = leaf.signed_by(&key, &issuer).map_err(certificate)?;
        write(&files.join(format!("{server}.der")), leaf.der())?;
        write(
            &files.join(format!("{server}.key")),
            &Zeroizing::new(key.serialize_der()),
        )?;
    }
    write(&files.join(AUTHORITY), authority_certificate.der())
}

// The key file is atomically replaced before retiring the staging key. If both
// files survived a crash, confirm the new unlock before removing machine.key.
fn move_store(store: &Path, secret: rtk_crypto::Passphrase) -> Result<rtk_crypto::Passphrase> {
    use rtk_crypto::{FileKeyStore, KeyStoreError, MachineId, MachineKey, Unlock};
    let local = store.join("machine.key");
    if local.try_exists()? {
        let file = store.join("keys.rce");
        let machine = MachineId::detect().map_err(domain)?;
        let key = MachineKey::load_or_create(&local).map_err(domain)?;
        match FileKeyStore::open(&file, Unlock::MachineKey(&key), &machine) {
            Ok(keys) => keys.rewrap(Unlock::Passphrase(&secret)).map_err(domain)?,
            Err(KeyStoreError::UnlockFailed) => {
                FileKeyStore::open(&file, Unlock::Passphrase(&secret), &machine).map_err(domain)?;
            }
            Err(error) => return Err(domain(error)),
        }
        std::fs::remove_file(local)?;
        rtk_crypto::private_fs::sync_directory(store)?;
    }
    Ok(secret)
}

/// On the custodian's machine, after an update of the program or where [`init`] had none: take the
/// release signers' records for the build that runs now, and show the class it states with them. A
/// running custodian states it when it restarts.
pub fn records(state: &Path, release_trust: Option<&Path>, conformance: &Path) -> Result<()> {
    let files = directory(state);
    load::<Host>(&files.join(HOST), "remote custodian")?;
    keep_records(&files, release_trust, Some(conformance))?;
    status(state)
}

fn keep_records(
    files: &Path,
    release_trust: Option<&Path>,
    conformance: Option<&Path>,
) -> Result<()> {
    for (source, target) in [(release_trust, RELEASE_TRUST), (conformance, CONFORMANCE)] {
        if let Some(source) = source {
            write(&files.join(target), &std::fs::read(source)?)?;
        }
    }
    Ok(())
}

/// On the custodian's machine: its keys, to compare with what others show for it, and the class it
/// states.
pub fn status(state: &Path) -> Result<()> {
    let files = directory(state);
    let host: Host = load(&files.join(HOST), "remote custodian")?;
    let digest = crate::process::file_digest(std::fs::File::open(crate::process::program()?)?)?;
    let record = record(&files, digest);
    print(&serde_json::json!({
        "bridge": served_bridge(&files)?,
        "url": host.url,
        "key_source": host.key_source.name(),
        "basis": "declared",
        "key_protection": "The running custodian holds decrypted keys. No hardware attestation. SC-1 requires a separate machine accessible only through the use API.",
        "physical_control_verified": false,
        "signed_controllers": placement(&files).ok().map(|p|p.controllers),
        "custodian_key": data_encoding::HEXLOWER.encode(&host.identity.custodian_key.to_bytes()),
        "statement_key": data_encoding::HEXLOWER.encode(&host.identity.statement_key.to_bytes()),
        "daemon_admitted": files.join(CLIENT).try_exists()?,
        "states": if record.is_ok() { CustodianClass::Sc1 } else { CustodianClass::Sc3 },
        "reason": record.err().map(|error| error.to_string()),
    }))
}

/// The release signers' record that the harness proved this construction with this build (§25 F2).
fn record(files: &Path, build: [u8; 32]) -> Result<ConformanceRecord> {
    let missing = |_| Error::absent("no release-signed conformance record for this build is here");
    let trust: rtk_kt::ReleaseTrust =
        load(&files.join(RELEASE_TRUST), "release trust").map_err(missing)?;
    let record: ConformanceRecord =
        load(&files.join(CONFORMANCE), "conformance record").map_err(missing)?;
    record
        .check(REMOTE, build, &trust.signers)
        .map_err(|_| Error::absent("the conformance record does not cover this build"))?;
    placement(files)?;
    Ok(record)
}

fn pair(files: &Path, host: &Host) -> Result<rtk_custodian::Placement> {
    let gate = pin(&std::fs::read(files.join(CLIENT))?)?;
    rtk_custodian::Placement::here(gate.0, host.identity.statement_key).map_err(domain)
}
fn placement(files: &Path) -> Result<rtk_custodian::Ownership> {
    let proof: rtk_custodian::Ownership = load(&files.join("ownership.rce"), "physical control")
        .map_err(|_| Error::absent("no independent physical control declaration"))?;
    let host = load(&files.join(HOST), "remote custodian")?;
    proof
        .check(&proof.owner, &pair(files, &host)?)
        .map_err(domain)?;
    Ok(proof)
}

fn verify_owner(
    proof: &rtk_custodian::Ownership,
    owner: &str,
    pair: &rtk_custodian::Placement,
) -> Result<()> {
    if owner != data_encoding::HEXLOWER.encode(&proof.owner.to_bytes()) {
        return Err(Error::denied(
            "compare the independent infrastructure authority key",
        ));
    }
    proof.check(&proof.owner, pair).map_err(domain)
}

/// Run only at the independent infrastructure desk, after inspecting the actual host owners.
pub async fn endorse(state: &Path, typed: &str, controllers: [String; 2]) -> Result<()> {
    let proposal: Grant = carried(typed, "the admitted pair").await?;
    let store = super::key_store(&state.join("infrastructure"))?;
    let key =
        crate::endpoint::signing_key(store.as_ref(), "placement", rtk_crypto::KeyClass::OrgRoot)?;
    let proof = rtk_custodian::Ownership::sign(proposal.pair, controllers, &key).map_err(domain)?;
    print(
        &serde_json::json!({"owner":data_encoding::HEXLOWER.encode(&proof.owner.to_bytes()),
        "handover":text(&proof)?, "declared":proof.controllers, "physical_control_verified":false}),
    )
}

pub async fn place(state: &Path, owner: &str) -> Result<()> {
    let files = directory(state);
    let host = load(&files.join(HOST), "remote custodian")?;
    let proof: rtk_custodian::Ownership = parse(&read().await?, "physical control")?;
    verify_owner(&proof, owner, &pair(&files, &host)?)?;
    write(
        &files.join("ownership.rce"),
        &rtk_codec::to_vec(&proof).map_err(domain)?,
    )?;
    grant(&files, host, Some(proof))
}

async fn open(
    state: &Path,
    external: Option<rtk_crypto::Passphrase>,
    restart: CancellationToken,
) -> Result<Opened> {
    let files = directory(state);
    open_role(
        state,
        Some(rtk_custodian::CellBackend::Unavailable),
        external,
        move |build| recorded(record(&files, build), CustodianClass::Sc1, REMOTE, build),
        restart,
    )
    .await
}

/// On the agent's machine: the daemon's client key, and what to carry to the custodian's machine.
pub fn request(state: &Path) -> Result<()> {
    let files = directory(state);
    if !files.join(CLIENT).try_exists()? {
        let key = rcgen::KeyPair::generate().map_err(certificate)?;
        let mut client = parameters("rtkd")?;
        client.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client = client.self_signed(&key).map_err(certificate)?;
        write(
            &files.join(CLIENT_KEY),
            &Zeroizing::new(key.serialize_der()),
        )?;
        write(&files.join(CLIENT), client.der())?;
    }
    show(
        &Request {
            certificate: std::fs::read(files.join(CLIENT))?,
        },
        "run `rtkd remote-custodian admit` with it on the custodian's machine",
    )
}

/// On the custodian's machine: admit the daemon whose request is on standard input, in place of
/// any other, and print what to carry back. A running custodian takes it up when it restarts.
pub async fn admit(state: &Path, typed: &str) -> Result<()> {
    let files = directory(state);
    let host: Host = load(&files.join(HOST), "remote custodian")?;
    let request: Request = carried(typed, "the daemon's request").await?;
    pin(&request.certificate)?;
    write(&files.join(CLIENT), &request.certificate)?;
    grant(&files, host, None)
}

fn grant(files: &Path, host: Host, ownership: Option<rtk_custodian::Ownership>) -> Result<()> {
    let next = if ownership.is_some() {
        "restart serve and carry this to connect with the independent authority key"
    } else {
        "carry this proposal to the independent infrastructure authority for endorse"
    };
    let grant = Grant {
        pair: pair(files, &host)?,
        ownership,
        url: host.url,
        addresses: host.addresses,
        authority: std::fs::read(files.join(AUTHORITY))?,
        pins: SERVER
            .iter()
            .map(|server| Ok(pin(&std::fs::read(files.join(format!("{server}.der")))?)?.0))
            .collect::<Result<_>>()?,
        identity: host.identity,
        bridge: host.bridge || served_bridge(files)?.is_some(),
    };
    show(&grant, next)
}

/// On the agent's machine: configure this daemon with the custodian whose answer is on standard
/// input. The daemon uses it from its next start, and no longer runs a custodian of its own.
pub async fn connect(state: &Path, typed: &str, owner: Option<&str>) -> Result<()> {
    let files = directory(state);
    if !files.join(CLIENT_KEY).try_exists()? {
        return Err(Error::refused(
            Outcome::NotFound,
            "this daemon's request; make it here first",
        ));
    }
    let grant: Grant = carried(typed, "the custodian's answer").await?;
    let ownership = match (grant.ownership, owner) {
        (Some(proof), Some(owner)) => {
            verify_owner(&proof, owner, &grant.pair)?;
            if proof.pair.statement_key != grant.identity.statement_key
                || proof.pair.gate != pin(&std::fs::read(files.join(CLIENT))?)?.0
            {
                return Err(Error::denied("another custodian or daemon"));
            }
            Some(proof.encode().map_err(domain)?)
        }
        (None, None) => None,
        _ => {
            return Err(Error::denied(
                "both the infrastructure authority and its declaration are needed",
            ));
        }
    };
    write(&files.join(AUTHORITY), &grant.authority)?;
    let path = |name: &str| std::path::absolute(files.join(name));
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let custodian = crate::config::RemoteCustodian {
        ownership,
        endpoint: grant.url,
        addresses: grant.addresses,
        ca: path(AUTHORITY)?,
        spki: grant.pins.iter().map(|pin| hex(pin)).collect(),
        custodian_key: hex(&grant.identity.custodian_key.to_bytes()),
        statement_key: hex(&grant.identity.statement_key.to_bytes()),
        client_certificate: path(CLIENT)?,
        client_key: path(CLIENT_KEY)?,
        bridge: grant.bridge,
    };
    let configuration = state.join("daemon.toml");
    let text = match std::fs::read_to_string(&configuration) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error.into()),
    };
    let mut document: toml::Table = text
        .parse()
        .map_err(|_| Error::malformed("daemon configuration"))?;
    let table = toml::Table::from_iter([(
        "custodian".to_owned(),
        toml::Value::try_from(&custodian)
            .map_err(|_| Error::malformed("remote custodian configuration"))?,
    )]);
    // The rest of the file is the operator's: it is rewritten only to replace a custodian.
    let document = if document.contains_key("custodian") {
        document.extend(table);
        toml::to_string(&document)
    } else {
        toml::to_string(&table).map(|table| format!("{text}\n{table}"))
    }
    .map_err(|_| Error::malformed("daemon configuration"))?;
    crate::config::DaemonConfig::from_toml(&document)?;
    write(&configuration, document.as_bytes())?;
    // What a daemon would find there now. The configuration stands either way.
    let reached = async {
        let remote = super::RemoteCustodian::connect(&custodian).await?;
        remote.describe().await?;
        Ok::<_, Error>(remote.shortfall())
    }
    .await;
    print(&serde_json::json!({
        "custodian_key": custodian.custodian_key,
        "reached": reached.is_ok(),
        "reason": match reached {
            Ok(shortfall) => shortfall.map(str::to_owned),
            Err(error) => Some(error.to_string()),
        },
        "next": "start the daemon again. The secrets of the custodian it ran itself are not moved: put them here anew",
    }))
}

/// Install only from the custodian console. The gate has no operation to replace these pins.
pub fn trust(state: &Path, connection: &Path, fingerprint: &str) -> Result<()> {
    let files = directory(state);
    load::<Host>(&files.join(HOST), "remote custodian")?;
    let pins = crate::connection::read(connection)?;
    if !pins.matches(fingerprint).map_err(domain)? {
        return Err(Error::denied("organization and log fingerprint"));
    }
    crate::connection::recipient_pins(&pins.broker, pins.kt.clone())?;
    write(
        &files.join("recipients.toml"),
        pins.to_toml().map_err(domain)?.as_bytes(),
    )?;
    print(
        &serde_json::json!({"fingerprint":pins.fingerprint().map_err(domain)?,"restart_required":true}),
    )
}

fn served_bridge(files: &Path) -> Result<Option<rtk_custodian::ServedBridge>> {
    let path = files.join(BRIDGE);
    path.try_exists()?
        .then(|| load(&path, "the bridge it serves"))
        .transpose()
}

/// Keep the credentials of this one bridge and nobody else's (§17.5, §17.6). The bridge's machine
/// proposes each credential's policy, so where it may go is named here, by the custodian's operator.
pub fn bridge(
    state: &Path,
    platform: crate::process::BridgePlatform,
    principal: rtk_types::PrincipalId,
    accounts: Vec<String>,
    destinations: Vec<String>,
) -> Result<()> {
    let files = directory(state);
    load::<Host>(&files.join(HOST), "remote custodian")?;
    let bridge =
        rtk_custodian::ServedBridge::new(principal, platform.as_str(), accounts, destinations)
            .map_err(domain)?;
    if served_bridge(&files)?.is_some_and(|served| {
        served.principal != bridge.principal || served.platform != bridge.platform
    }) {
        return Err(Error::denied(
            "this custodian keeps another bridge's credentials; give this bridge a custodian of its own",
        ));
    }
    write(
        &files.join(BRIDGE),
        &rtk_codec::to_vec(&bridge).map_err(domain)?,
    )?;
    print(&serde_json::json!({"bridge":bridge,"restart_required":true}))
}

/// Replace the entire list, including with a signed empty list.
pub fn partners(state: &Path, file: &Path) -> Result<()> {
    let files = directory(state);
    let pins = crate::connection::read(&files.join("recipients.toml"))?;
    let bytes = crate::partners::read(file)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "partner list"))?;
    let list = crate::partners::decode(&bytes)?;
    crate::partners::verify_custodian_list(&pins.broker, &list)?;
    write(&files.join(crate::partners::FILE), &bytes)?;
    print(&serde_json::json!({"partners":list.statement.partners.len(),"restart_required":true}))
}

/// The recovery key is public. Compare its name on the separate deciding device.
pub fn backup_key(state: &Path, file: &Path, name: &str) -> Result<()> {
    let files = directory(state);
    load::<Host>(&files.join(HOST), "remote custodian")?;
    let binding = crate::recovery::printed_backup_key(&std::fs::read(file)?)?;
    let key = binding.statement.key;
    if name != crate::recovery::backup_key_name(&key) {
        return Err(Error::denied("recovery key name"));
    }
    write(
        &files.join("backup-key.rce"),
        &rtk_codec::to_vec(&key).map_err(domain)?,
    )?;
    print(&serde_json::json!({"recovery_key_name":name,"restart_required":true}))
}

/// Only a fresh installation can adopt a backup. The key file is the owner-only
/// single-backup key produced by recovery open-backup on the deciding machine.
pub fn restore(state: &Path, backup: &Path, key_file: &Path) -> Result<()> {
    use std::io::Read;
    rtk_ipc::ensure_secure_socket_dir(state)?;
    if std::fs::read_dir(state)?.next().is_some() {
        return Err(Error::denied(
            "restore requires an empty state directory before init",
        ));
    }
    let backup = crate::recovery::custody_file(backup)?;
    let mut file = rtk_crypto::private_fs::open(key_file)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(seed.as_mut())?;
    if file.read(&mut [0u8; 1])? != 0 {
        return Err(Error::malformed("backup key size"));
    }
    // A crash before rename leaves no live key store. After rename init uses the normal
    // crash-safe restore path before any host keys or daemon admission are published.
    let pending = tempfile::tempdir_in(state)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(pending.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    rtk_crypto::private_fs::restrict_empty_directory(pending.path())?;
    #[cfg(windows)]
    let keys = super::key_store_under(
        pending.path(),
        rtk_crypto::MachineKey::load_or_create_protected,
        None,
    )?;
    #[cfg(not(windows))]
    let keys = super::key_store(pending.path())?;
    let restored = rtk_custodian::backup::RestoredCustody::open(
        &backup,
        &seed,
        keys.as_ref(),
        &mut rand_core::OsRng,
    )
    .map_err(domain)?;
    drop(keys);
    write(
        &pending.path().join(super::RESTORE_FILE),
        &rtk_codec::to_vec(&restored).map_err(domain)?,
    )?;
    std::fs::rename(pending.path(), state.join("custodian"))?;
    rtk_crypto::private_fs::sync_directory(state)?;
    print(
        &serde_json::json!({"pending":data_encoding::HEXLOWER.encode(&restored.custodian().to_bytes()),"next":"run remote-custodian init and pair again"}),
    )
}

/// Stop the service first. Forget the admitted client and its deployment approval.
pub fn disconnect(state: &Path) -> Result<()> {
    let files = directory(state);
    load::<Host>(&files.join(HOST), "remote custodian")?;
    for file in [CLIENT, "ownership.rce"] {
        match std::fs::remove_file(files.join(file)) {
            Ok(()) => rtk_crypto::private_fs::sync_directory(&files)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    status(state)
}

/// Serve the custodian's use API until `stop`.
pub async fn serve(state: &Path, stop: impl Future<Output = ()>) -> Result<()> {
    serve_on(state, stop, crate::second_device::host_mark).await
}

/// Exercise the server with a simulated second machine in the process tests.
#[cfg(feature = "test-support")]
pub async fn serve_fixture(state: &Path, stop: impl Future<Output = ()>) -> Result<()> {
    // The console signed the installation's real, pair-scoped mark. Simulate
    // separation only for the client's independently scoped connection probe.
    let machine = placement(&directory(state))?.pair.machine;
    serve_on(state, stop, move |name| {
        let mark = crate::second_device::host_mark(name);
        if mark.machine == Some(machine) {
            mark
        } else {
            rtk_identity::HostMark::new(name, Some(b"another"), Some(b"another"))
        }
    })
    .await
}

async fn serve_on(
    state: &Path,
    stop: impl Future<Output = ()>,
    mark: impl Fn(rtk_types::PrincipalId) -> rtk_identity::HostMark + Clone + Send + Sync + 'static,
) -> Result<()> {
    let socket = super::entry_socket(state)?;
    let files = directory(state);
    let host: Host = load(&files.join(HOST), "remote custodian")?;
    let client = match std::fs::read(files.join(CLIENT)) {
        Ok(client) => client,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::refused(
                Outcome::NotAdmitted,
                "no daemon is admitted to this custodian yet",
            ));
        }
        Err(error) => return Err(error.into()),
    };
    let [active, _] = SERVER.map(|server| {
        (
            files.join(format!("{server}.der")),
            files.join(format!("{server}.key")),
        )
    });
    let server = identity(&active.0, &active.1)?;
    let cancellation = CancellationToken::new();
    if !state.join("custodian/keys.rce").try_exists()? {
        return Err(Error::denied(
            "the remote custodian's key store is missing. Restore its original state",
        ));
    }
    let Opened {
        custodian, info, ..
    } = open(
        state,
        host.key_source.unlock(&files).await?,
        cancellation.clone(),
    )
    .await?;
    if info.identity.statement_key != host.identity.statement_key {
        return Err(Error::denied(
            "the store does not belong to this remote custodian",
        ));
    }
    if let Some(bridge) = served_bridge(&files)? {
        custodian.serve_only(bridge);
    } else if host.bridge {
        custodian.serve_bridge();
    }
    let path = files.join("recipients.toml");
    if path.try_exists()? {
        let pins = crate::connection::read(&path)?;
        let state = files.clone();
        crate::partners::pin_at_start(
            &custodian,
            &pins.broker,
            move || crate::partners::installed(&state),
            cancellation.clone(),
        )
        .await?;
        custodian.pin_keys(crate::connection::recipient_pins(&pins.broker, pins.kt)?);
    }
    let key = files.join("backup-key.rce");
    if key.try_exists()? {
        custodian
            .pin_remote_backup(load(&key, "backup key")?)
            .map_err(domain)?;
    }
    custodian.establish_conformance(false);
    let listener = tokio::net::TcpListener::bind(host.listen).await?;
    note!(
        Info,
        Step::Listener,
        "serving the custodian's use API",
        port = host.listen.port()
    );
    let mut seed = Zeroizing::new([0; 32]);
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut *seed)
        .map_err(|_| Error::refused(Outcome::Failed, "entry credential"))?;
    let (tokens, _) = super::token_from_entropy(seed.clone())?;
    let local = rtk_ipc::IpcListener::bind(
        &socket,
        rtk_ipc::PeerAuthorization::for_current_user(tokens),
    )
    .await?;
    write(&socket.with_extension("token"), &*seed)?;
    let ingest = rtk_custodian::remote::serve_entries(custodian.clone(), local);
    let monitor = custodian.run_authority_monitor(cancellation.cancelled());
    let served = rtk_custodian::remote::serve_managed(
        custodian.clone(),
        listener,
        server,
        (
            TrustRoots::Private(vec![client.clone().into()]),
            vec![pin(&client)?],
        ),
        mark,
        move |identity| {
            if identity.statement_key != host.identity.statement_key {
                return Err(Outcome::SignatureInvalid.into());
            }
            let current = Host {
                identity,
                ..host.clone()
            };
            write(&files.join(HOST), &rtk_codec::to_vec(&current)?)
                .map_err(|e| rtk_custodian::Error::from(e.outcome()))
        },
        stop,
    );
    let result = tokio::select! {
        result = ingest => result.map_err(domain),
        served = served => served.map_err(|error| {
            Error::refused(error.outcome(), "the custodian's use API")
        }),
        () = monitor => Err(Error::refused(Outcome::Failed, "the custodian's authority monitor")),
    };
    cancellation.cancel();
    result
}
