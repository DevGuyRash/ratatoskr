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
//! 4. On the agent's machine, [`connect`] configures the daemon with them.
//!
//! [`serve`] answers the use API and runs a separate local ingest listener for
//! `rtk secret put --entry` (§7.11). The class it states is SC-1. It
//! is in force only while the release signers' record covers this build, the daemon has read the
//! statement's digest in its principal's KT entry, and the daemon runs on another machine. A
//! virtual machine that the agent's machine runs cannot be told from a separate one: whoever
//! controls the host controls it, and its operator must not call it separate.
use super::{Opened, REMOTE, domain, open_role, recorded};
use crate::{
    Error, Result,
    second_device::{parse, print, read, text},
};
use rtk_custodian::protocol::CustodianIdentity;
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

/// Where the custodian is served, as its operator set it up.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Host {
    url: String,
    addresses: Vec<IpAddr>,
    listen: SocketAddr,
    identity: CustodianIdentity,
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
    url: String,
    addresses: Vec<IpAddr>,
    #[serde(with = "serde_bytes")]
    authority: Vec<u8>,
    pins: Vec<[u8; 32]>,
    identity: CustodianIdentity,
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

fn certificate(error: rcgen::Error) -> Error {
    tracing::debug!(%error, "remote custodian certificate");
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

/// On the custodian's machine: make the custodian, whose use API is served at `url`.
pub async fn init(
    state: &Path,
    url: &str,
    addresses: Vec<IpAddr>,
    listen: Option<SocketAddr>,
    release_trust: Option<&Path>,
    conformance: Option<&Path>,
) -> Result<()> {
    let files = directory(state);
    if state.join("endpoint.db").try_exists()? {
        return Err(Error::denied(
            "this directory belongs to a daemon; give the custodian its own, on another machine",
        ));
    }
    if files.join(HOST).try_exists()? {
        return Err(Error::denied("this custodian is already set up"));
    }
    let destination = rtk_net::Destination::parse(url).map_err(domain)?;
    if destination.protocol() != rtk_net::Protocol::Https
        || addresses.is_empty()
        || addresses.len() > 8
    {
        return Err(Error::malformed("the custodian's https URL and addresses"));
    }
    let name = url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .ok_or_else(|| Error::malformed("the custodian's host name"))?;
    let name = name.trim_matches(['[', ']']).to_owned();
    rtk_ipc::ensure_secure_socket_dir(state)?;
    keep_records(&files, release_trust, conformance)?;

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
    write(&files.join(AUTHORITY), authority_certificate.der())?;

    let opened = open(state, CancellationToken::new()).await?;
    let host = Host {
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
    };
    // Last: without it nothing here counts as set up.
    write(
        &files.join(HOST),
        &rtk_codec::to_vec(&host).map_err(domain)?,
    )?;
    status(state)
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
    let digest = crate::process::file_digest(std::fs::File::open(std::env::current_exe()?)?)?;
    let record = record(&files, digest);
    print(&serde_json::json!({
        "url": host.url,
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
    Ok(record)
}

async fn open(state: &Path, restart: CancellationToken) -> Result<Opened> {
    let files = directory(state);
    open_role(
        state,
        Some(rtk_custodian::CellBackend::Unavailable),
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
    let grant = Grant {
        url: host.url,
        addresses: host.addresses,
        authority: std::fs::read(files.join(AUTHORITY))?,
        pins: SERVER
            .iter()
            .map(|server| Ok(pin(&std::fs::read(files.join(format!("{server}.der")))?)?.0))
            .collect::<Result<_>>()?,
        identity: host.identity,
    };
    show(
        &grant,
        "start `rtkd remote-custodian serve`, again if it runs: until then a daemon admitted before keeps its access. Then run `rtkd remote-custodian connect` with this on the daemon's machine",
    )
}

/// On the agent's machine: configure this daemon with the custodian whose answer is on standard
/// input. The daemon uses it from its next start, and no longer runs a custodian of its own.
pub async fn connect(state: &Path, typed: &str) -> Result<()> {
    let files = directory(state);
    if !files.join(CLIENT_KEY).try_exists()? {
        return Err(Error::refused(
            Outcome::NotFound,
            "this daemon's request; make it here first",
        ));
    }
    let grant: Grant = carried(typed, "the custodian's answer").await?;
    write(&files.join(AUTHORITY), &grant.authority)?;
    let path = |name: &str| std::path::absolute(files.join(name));
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let custodian = crate::config::RemoteCustodian {
        endpoint: grant.url,
        addresses: grant.addresses,
        ca: path(AUTHORITY)?,
        spki: grant.pins.iter().map(|pin| hex(pin)).collect(),
        custodian_key: hex(&grant.identity.custodian_key.to_bytes()),
        statement_key: hex(&grant.identity.statement_key.to_bytes()),
        client_certificate: path(CLIENT)?,
        client_key: path(CLIENT_KEY)?,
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

/// Serve the custodian's use API until `stop`.
pub async fn serve(state: &Path, stop: impl Future<Output = ()>) -> Result<()> {
    serve_on(state, stop, crate::second_device::host_mark).await
}

/// Exercise the server with a simulated second machine in the process tests.
#[cfg(feature = "test-support")]
pub async fn serve_fixture(state: &Path, stop: impl Future<Output = ()>) -> Result<()> {
    serve_on(state, stop, |name| {
        rtk_identity::HostMark::new(name, Some(b"another"), Some(b"another"))
    })
    .await
}

async fn serve_on(
    state: &Path,
    stop: impl Future<Output = ()>,
    mark: fn(rtk_types::PrincipalId) -> rtk_identity::HostMark,
) -> Result<()> {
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
    let Opened { custodian, .. } = open(state, cancellation.clone()).await?;
    custodian.establish_conformance(false);
    let listener = tokio::net::TcpListener::bind(host.listen).await?;
    tracing::info!(target: "rtk_service", listen = %host.listen, "serving the custodian's use API");
    let mut seed = Zeroizing::new([0; 32]);
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut *seed)
        .map_err(|_| Error::refused(Outcome::Failed, "entry credential"))?;
    let (tokens, _) = super::token_from_entropy(seed.clone())?;
    let local = rtk_ipc::IpcListener::bind(
        super::entry_socket(state),
        rtk_ipc::PeerAuthorization::for_current_user(tokens),
    )
    .await?;
    write(&super::entry_socket(state).with_extension("token"), &*seed)?;
    let ingest = rtk_custodian::remote::serve_entries(custodian.clone(), local);
    let monitor = custodian.run_authority_monitor(cancellation.cancelled());
    let served = rtk_custodian::remote::serve_remote(
        custodian.clone(),
        listener,
        server,
        TrustRoots::Private(vec![client.clone().into()]),
        vec![pin(&client)?],
        mark,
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
