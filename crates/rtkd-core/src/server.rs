//! Setting up a server for an organization (PRD §4.1, §4.2, §7.6, §17.5, §19): a standalone broker
//! with its keys, certificate, stores, journals and transparency log; the operator's own daemon,
//! which holds the organization's root and identity authority; and the public connection file that
//! other machines join with.
//!
//! ```text
//! DIR/broker/          the broker's configuration, key seed, certificate and databases
//! DIR/operator/        the state directory of the operator's daemon
//! DIR/connection.toml  what the operator hands out; public
//! ```
use crate::{Error, Result, endpoint::EndpointRuntime, ops::domain};
use rtk_crypto::KeyStore;
use rtk_sdk::provision::{Connection, RemoteBrokerProvision};
use rtk_types::Outcome;
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

mod copies;
mod journals;
pub mod peering;
mod resume;
pub mod upkeep;

pub use copies::{
    GOES_ON, Restored, Standing, WAY_BACK, back_up, hold_operator, require_original, restore,
};
pub use journals::copy_heads;
pub use resume::{Resumed, resume, resume_with};

/// What the broker pins of the organization.
const TRUST: &str = "trust.rce";
const CONNECTION: &str = "connection.toml";
/// What a new server says about a practice its operator has not declared yet.
const UNDECLARED: &str = rtk_kt::StorageDeclaration::UNDECLARED;
/// How long a certificate of the server's own authority is valid: within what public ones may be.
const CERTIFICATE_DAYS: i64 = 397;
const AUTHORITY_DAYS: i64 = 3650;

/// Where the broker's certificate comes from.
#[derive(Clone, Debug)]
pub enum Certificate {
    /// An authority made for this server alone, whose certificate the connection file carries.
    PrivateAuthority,
    /// The operator's own chain and PKCS#8 key (PEM), read where they are. `authority` is the
    /// certificate it chains to, when that is not a public one.
    Files {
        chain: PathBuf,
        key: PathBuf,
        authority: Option<PathBuf>,
    },
    /// Ordered and renewed by the broker over ACME HTTP-01.
    Acme {
        directory: String,
        contacts: Vec<String>,
        http_listen: SocketAddr,
        /// A private ACME server's certificate authority (PEM), and where that server is.
        authority: Option<PathBuf>,
        addresses: Vec<IpAddr>,
    },
}

/// The TLS-terminating proxy in front of a broker.
#[derive(Clone, Debug)]
pub struct Proxy {
    /// The authority (PEM) of the client certificate the proxy shows the broker. The broker then
    /// takes no other connection.
    pub clients: PathBuf,
    /// What the certificate members see at the proxy chains to, when that is not a public one.
    pub authority: Option<PathBuf>,
}

/// What an operator decides about a new server.
#[derive(Clone, Debug)]
pub struct Setup {
    pub directory: PathBuf,
    /// The domain of the organization's handles, `name@domain`.
    pub domain: String,
    /// The host, and port unless it is 443, under which members reach the broker.
    pub address: String,
    pub listen: SocketAddr,
    /// Addresses members use instead of what the host name resolves to; needed for private ones.
    pub addresses: Vec<IpAddr>,
    pub certificate: Certificate,
    /// A reverse proxy ends TLS in front of the broker (§4.9).
    pub proxy: Option<Proxy>,
    /// A file with the `[journal.object_store]` tables of a broker's configuration, for a server
    /// whose journals are not to be lost with its disk (§19). Chosen here for good: journals do not
    /// move between stores.
    pub journals: Option<PathBuf>,
    /// Storage practices the operator declares to members (§19).
    pub encryption_layer: Option<rtk_kt::EncryptionLayer>,
    pub at_rest_encryption: Option<String>,
    pub backup_retention_days: Option<u64>,
    /// Who runs this server, under which law and on whose infrastructure: the statement every
    /// member can read (§3.8).
    pub operator: String,
    pub jurisdiction: String,
    pub infrastructure: String,
}

/// The parts of a server directory.
pub struct Layout {
    root: PathBuf,
}
impl Layout {
    /// The server in `directory`, which has to be an absolute path: services start elsewhere.
    pub fn new(directory: &Path) -> Result<Self> {
        Ok(Self {
            root: std::path::absolute(directory)?,
        })
    }
    pub fn broker(&self) -> PathBuf {
        self.root.join("broker")
    }
    pub fn broker_configuration(&self) -> PathBuf {
        self.broker().join("broker.toml")
    }
    pub fn operator(&self) -> PathBuf {
        self.root.join("operator")
    }
    pub fn connection(&self) -> PathBuf {
        self.root.join(CONNECTION)
    }
    /// Refuse a directory whose name leaves no room for the daemon's socket in it, before anything
    /// is made there: a Unix socket's path has at most 107 bytes.
    pub(crate) fn require_short(&self) -> Result<()> {
        if self.operator().join("api/rtkd.sock").as_os_str().len() > 107 {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "the name of this directory is too long for the daemon's socket in it: use one of at most 80 bytes",
            ));
        }
        Ok(())
    }
    /// Refuse a directory that `rtkd server init` did not finish.
    pub fn require(&self) -> Result<()> {
        if self.connection().try_exists()? {
            Ok(())
        } else {
            Err(Error::refused(
                Outcome::NotFound,
                "no server here: run `rtkd server init` for this directory first",
            ))
        }
    }
}

/// Set up the server. Everything it makes is kept, so repeating an interrupted call completes it;
/// a finished server is never set up again.
pub async fn initialize(setup: &Setup) -> Result<Connection> {
    let layout = Layout::new(&setup.directory)?;
    if layout.connection().try_exists()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this directory already holds a server",
        ));
    }
    layout.require_short()?;
    let pool = crate::release_desk::deployment_pool()?.map(|pool| pool.list);
    let endpoint = format!("wss://{}/v1/ws", setup.address);
    let destination = rtk_net::Destination::parse(&endpoint).map_err(domain)?;
    for value in [&setup.operator, &setup.jurisdiction, &setup.infrastructure]
        .into_iter()
        .chain(setup.at_rest_encryption.as_ref())
    {
        if value.trim().is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
            return Err(Error::malformed(
                "operator, jurisdiction, infrastructure or at-rest encryption",
            ));
        }
    }
    // Before anything is made, because what is wrong with it is easily put right now.
    let journals = journals::Journals::read(setup.journals.as_deref())?;
    if setup
        .backup_retention_days
        .is_some_and(|days| days > rtk_kt::StorageDeclaration::MAX_DAYS)
    {
        return Err(Error::malformed("backup retention in days"));
    }
    if let Some(limit) = journals.backup_limit()
        && setup.backup_retention_days.is_none_or(|days| days > limit)
    {
        return Err(Error::Explained {
            outcome: Outcome::Malformed,
            reason: format!(
                "With --journals, declare --backup-retention-days (at most {limit} for this lock)."
            ),
        });
    }
    for directory in [&layout.root, &layout.broker()] {
        rtk_ipc::ensure_secure_socket_dir(directory)?;
    }
    let broker = layout.broker();
    // The daemon founds the organization: its root, its identity authority and the operator's own
    // identity. The broker then learns of them before it serves anybody.
    let runtime =
        EndpointRuntime::open_as(&layout.operator(), &crate::endpoint::EnrollAs::Person).await?;
    let mut anchor = runtime.broker_anchor().await?;
    anchor.namespace = Some(namespace(&runtime, &anchor, &setup.domain)?);
    let (tls, own_authority) = certificate(&broker, destination.host(), &setup.certificate)?;
    let authority = match &setup.proxy {
        Some(proxy) => read_authority(proxy.authority.as_deref())?,
        None => own_authority,
    };
    let connection = Connection {
        broker: RemoteBrokerProvision {
            endpoint: endpoint.clone(),
            ca: authority,
            broker: rtk_sdk::local_broker::key(&broker).map_err(domain)?,
            anchor: anchor.clone(),
            addresses: setup.addresses.clone(),
            behind_proxy: setup.proxy.is_some(),
        },
        kt: rtk_sdk::local_broker::kt_trust(&broker).map_err(domain)?,
        witness_routes: Default::default(),
    };
    let text = connection.to_toml().map_err(domain)?;
    crate::connection::replace(&broker, TRUST, &rtk_codec::to_vec(&anchor).map_err(domain)?)?;
    journals.store(&broker)?;
    let configuration = configuration(setup, &broker, &tls, &journals)?;
    crate::connection::replace(&broker, "broker.toml", configuration.as_bytes())?;
    enter_operator(&layout, &runtime).await?;
    drop(runtime);
    if rtk_broker::place::standing(&broker)? != rtk_broker::place::Standing::Here {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this directory was copied before its set-up was finished: set the server up in a new one",
        ));
    }
    crate::connection::write(&layout.operator(), &connection)?;
    // People enroll with a passkey made on their own computer, which this daemon verifies.
    let daemon = crate::config::DaemonConfig::load(layout.operator().join("daemon.toml"))?
        .with_webauthn(crate::first_device::RELYING_PARTY)?;
    crate::connection::replace(
        &layout.operator(),
        "daemon.toml",
        daemon.to_toml()?.as_bytes(),
    )?;
    rtk_broker::place::claim(&layout.operator(), &layout.operator().canonicalize()?)?;
    // The daemon has to accept what it will start with.
    EndpointRuntime::open(&layout.operator()).await?;
    if let Some(list) = pool {
        let witnesses = list
            .witnesses
            .into_iter()
            .map(|record| upkeep::Witness {
                record,
                route: Default::default(),
            })
            .collect();
        return upkeep::configure_witnesses(&layout, connection, witnesses, list.k);
    }
    crate::connection::replace(&layout.root, CONNECTION, text.as_bytes())?;
    Ok(connection)
}

/// The connection to the broker inside one person's own installation, for another program of the
/// same machine: that broker listens on the loopback interface alone.
pub fn local_connection(state: &Path) -> Result<Connection> {
    let broker = state.join("broker");
    let configuration = broker.join("broker.toml");
    if !configuration.try_exists()? {
        return Err(Error::refused(
            Outcome::NotFound,
            "this installation has no broker of its own: run `rtk up` first",
        ));
    }
    let listen = rtk_broker::BrokerConfig::load(&configuration)
        .map_err(domain)?
        .server
        .listen;
    let (key, kt) = rtk_sdk::local_broker::existing_identity(&broker).map_err(domain)?;
    let connection = Connection {
        broker: RemoteBrokerProvision {
            endpoint: format!("wss://{listen}/v1/ws"),
            ca: std::fs::read(broker.join("tls.der"))?,
            broker: key,
            anchor: rtk_codec::from_slice(&std::fs::read(broker.join(TRUST))?).map_err(domain)?,
            addresses: vec![listen.ip()],
            behind_proxy: false,
        },
        kt,
        witness_routes: Default::default(),
    };
    connection.validate().map_err(domain)?;
    Ok(connection)
}

/// The organization's handle domain, signed by the root of `anchor`.
fn namespace(
    runtime: &EndpointRuntime,
    anchor: &rtk_sdk::local_broker::TrustAnchor,
    name: &str,
) -> Result<rtk_proto::Signed<rtk_identity::OrgNamespace>> {
    let root = runtime
        .identity_keys()?
        .signing_key(crate::endpoint::ROOT_KEY)
        .map_err(domain)?
        .ok_or_else(|| Error::denied("organization root"))?;
    crate::founded_root::sign_domain(anchor.org, 0, &name.to_ascii_lowercase(), &root)
}

/// Record the operator's own identity in the broker's log, which starts the broker once with its
/// real stores and journals on a loopback port nobody knows: a configuration that cannot serve
/// fails here, before anyone is invited.
async fn enter_operator(layout: &Layout, runtime: &EndpointRuntime) -> Result<()> {
    let (mut config, scratch) = scratch_configuration(layout)?;
    let entry = rtk_sdk::local_broker::endpoint_entry(runtime.endpoint())
        .await
        .map_err(domain)?;
    let file = scratch.path().join("operator.rce");
    std::fs::write(&file, rtk_codec::to_vec(&entry).map_err(domain)?)?;
    config.state.bootstrap_kt = vec![file];
    let launched = rtk_broker::launch(&config, false)
        .await
        .map_err(|error| journals::explained("the new broker does not start", &error))?;
    let serves = launched.mode() == rtk_broker::ServingMode::Serving && launched.report.kt_complete;
    launched.shutdown().await;
    if !serves {
        return Err(Error::refused(
            Outcome::JournalUnavailable,
            "the place for the journals holds something this server did not write, such as another server's journals: name an empty prefix of the bucket",
        ));
    }
    Ok(())
}

/// The broker's configuration for one start that only this process sees: on a loopback port, with a
/// certificate of its own in the directory returned.
fn scratch_configuration(layout: &Layout) -> Result<(rtk_broker::BrokerConfig, tempfile::TempDir)> {
    let mut config =
        rtk_broker::BrokerConfig::load(&layout.broker_configuration()).map_err(domain)?;
    let scratch = tempfile::tempdir_in(layout.broker())?;
    let generated = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])
        .map_err(|_| Error::refused(Outcome::Failed, "loopback certificate"))?;
    config.server.tls_cert = scratch.path().join("cert.pem");
    config.server.tls_key = scratch.path().join("key.pem");
    std::fs::write(&config.server.tls_cert, generated.cert.pem())?;
    private(
        &config.server.tls_key,
        Zeroizing::new(generated.signing_key.serialize_pem()).as_bytes(),
    )?;
    config.server.listen = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    config.acme = None;
    config.federation = None;
    Ok((config, scratch))
}

fn private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = rtk_crypto::private_fs::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// The lines of `[server]` and `[acme]` that name the certificate.
struct Tls {
    chain: PathBuf,
    key: PathBuf,
    acme: Option<String>,
}

fn quoted(value: &str) -> String {
    toml::Value::String(value.to_owned()).to_string()
}

fn path_text(path: &Path) -> Result<String> {
    path.to_str()
        .map(quoted)
        .ok_or_else(|| Error::malformed("path is not UTF-8"))
}

/// Prepare the broker's certificate. Returns what its configuration says about it, and the
/// certificate authority members need, empty for a public one.
/// A certificate authority for the connection file. None: the public web roots.
fn read_authority(file: Option<&Path>) -> Result<Vec<u8>> {
    match file {
        None => Ok(Vec::new()),
        Some(file) => rtk_sdk::provision::certificate_from_pem(&std::fs::read_to_string(file)?)
            .map_err(domain),
    }
}

fn certificate(broker: &Path, host: &str, source: &Certificate) -> Result<(Tls, Vec<u8>)> {
    match source {
        Certificate::PrivateAuthority => {
            let der = issue(broker, host)?;
            Ok((
                Tls {
                    chain: "tls.pem".into(),
                    key: "tls-key.pem".into(),
                    acme: None,
                },
                der,
            ))
        }
        Certificate::Files {
            chain,
            key,
            authority: root,
        } => {
            let (chain, key) = (std::path::absolute(chain)?, std::path::absolute(key)?);
            rtk_net::tls::TlsIdentity::from_files(&chain, &key).map_err(|error| {
                tracing::error!(%error, "unusable certificate chain or key");
                Error::refused(
                    Outcome::PolicyDenied,
                    "the certificate chain and its key, which only this account may read",
                )
            })?;
            Ok((
                Tls {
                    chain,
                    key,
                    acme: None,
                },
                read_authority(root.as_deref())?,
            ))
        }
        Certificate::Acme {
            directory,
            contacts,
            http_listen,
            authority: root,
            addresses,
        } => {
            let list = |values: Vec<String>| values.join(", ");
            let mut section = format!(
                "\n[acme]\ndirectory = {}\ndomains = [{}]\ncontacts = [{}]\n# You accepted the terms of this certificate authority with --accept-terms.\naccept_terms = true\nstate_dir = \"acme\"\n# Public port 80 of the host has to reach this address.\nhttp_listen = \"{http_listen}\"\n",
                quoted(directory),
                quoted(host),
                list(contacts.iter().map(|contact| quoted(contact)).collect()),
            );
            if let Some(root) = root {
                section.push_str(&format!(
                    "ca_file = {}\ninternal_addresses = [{}]\n",
                    path_text(&std::path::absolute(root)?)?,
                    list(addresses.iter().map(|a| format!("\"{a}\"")).collect()),
                ));
            }
            Ok((
                Tls {
                    chain: "tls.pem".into(),
                    key: "tls-key.pem".into(),
                    acme: Some(section),
                },
                read_authority(root.as_deref())?,
            ))
        }
    }
}

/// Issue a certificate for `host` from the server's own authority, which is made on first use, and
/// return that authority's certificate. The broker serves it from its next start.
pub fn issue(broker: &Path, host: &str) -> Result<Vec<u8>> {
    issue_as(
        broker,
        host,
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
    )
}

/// [`issue`] for the `uses` of a certificate, with everything kept in `broker`: the authority in
/// `ca.pem` and `ca-key.pem`, the certificate in `tls.pem` and `tls-key.pem`.
fn issue_as(
    broker: &Path,
    host: &str,
    uses: Vec<rcgen::ExtendedKeyUsagePurpose>,
) -> Result<Vec<u8>> {
    let failed = |_: rcgen::Error| Error::refused(Outcome::Failed, "certificate generation");
    let now = time::OffsetDateTime::now_utc();
    let key_file = broker.join("ca-key.pem");
    let key = if key_file.try_exists()? {
        rcgen::KeyPair::from_pem(&Zeroizing::new(std::fs::read_to_string(&key_file)?))
            .map_err(failed)?
    } else {
        let key = rcgen::KeyPair::generate().map_err(failed)?;
        private(&key_file, Zeroizing::new(key.serialize_pem()).as_bytes())?;
        key
    };
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(failed)?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "Ratatoskr server certificate authority",
    );
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(AUTHORITY_DAYS);
    let root_file = broker.join("ca.pem");
    if !root_file.try_exists()? {
        let root = params.self_signed(&key).map_err(failed)?;
        crate::connection::replace(broker, "ca.pem", root.pem().as_bytes())?;
    }
    let root = rtk_sdk::provision::certificate_from_pem(&std::fs::read_to_string(&root_file)?)
        .map_err(domain)?;
    let mut leaf = rcgen::CertificateParams::new(vec![host.trim_matches(['[', ']']).to_owned()])
        .map_err(failed)?;
    leaf.not_before = now - time::Duration::hours(1);
    leaf.not_after = now + time::Duration::days(CERTIFICATE_DAYS);
    leaf.extended_key_usages = uses;
    leaf.use_authority_key_identifier_extension = true;
    let leaf_key = rcgen::KeyPair::generate().map_err(failed)?;
    let issued = leaf
        .signed_by(&leaf_key, &rcgen::Issuer::new(params, key))
        .map_err(failed)?;
    // The key first: a broker that starts between the two refuses the pair instead of serving it.
    journals::replace_private(
        broker,
        "tls-key.pem",
        Zeroizing::new(leaf_key.serialize_pem()).as_bytes(),
    )?;
    crate::connection::replace(broker, "tls.pem", issued.pem().as_bytes())?;
    Ok(root)
}

fn configuration(
    setup: &Setup,
    broker: &Path,
    tls: &Tls,
    journals: &journals::Journals,
) -> Result<String> {
    let undeclared = UNDECLARED;
    let journals = journals.configuration()?;
    let layer = setup.encryption_layer.map_or_else(String::new, |v| {
        format!("encryption_layer = {}\n", quoted(v.name()))
    });
    let backups = setup.backup_retention_days.map_or_else(
        || "# backup_retention_days = ...  # unknown until declared\n".to_owned(),
        |days| format!("backup_retention_days = {days}\n"),
    );
    let proxy = match &setup.proxy {
        Some(proxy) => format!(
            "# TLS ends at a reverse proxy. Its client certificate has to come from this authority.\n\
             proxy_ca = {}\n",
            path_text(&std::path::absolute(&proxy.clients)?)?
        ),
        None => String::new(),
    };
    let text = format!(
        "# The broker of this server. `rtkd server init` wrote it; edit it freely, then run\n\
         # `rtkd server check` and restart. It never holds a secret, only the files that do.\n\
         [server]\nlisten = \"{listen}\"\ntls_cert = {chain}\ntls_key = {key}\n{proxy}\
         \n[state]\ndir = {state}\n\
         # The operator dates log heads. For independent witnesses, see [journal] and\n\
         # `rtkd server witnesses`.\n\
         member_operated_log = true\n\
         \n[store]\nbackend = \"sqlite\"\npath = \"primary.db\"\n\
         \n{journals}\
         \n[trust]\nanchors = [\"trust.rce\"]\n\
         \n# What every member can read about who runs this server. Declare your own practice.\n\
         [operator]\noperator = {operator}\njurisdiction = {jurisdiction}\n\
         client_ip_retention = \"{undeclared}\"\nsession_log_retention = \"{undeclared}\"\n\
         audit_log_retention = \"{undeclared}\"\ndelivery_record_retention = \"{undeclared}\"\n\
         link_webhook_log_retention = \"{undeclared}\"\njoin_request_retention = \"{undeclared}\"\n\
         call_metadata_retention = \"{undeclared}\"\n{layer}at_rest_encryption = {encryption}\n\
         legal_demand_policy = \"{undeclared}\"\ntransparency_report_cadence = \"{undeclared}\"\n\
         roles = [\"enrollment-service\"]\n{backups}\
         \n[operator.independence]\ncontrolling_entity = {operator}\nadministrators = [{operator}]\n\
         hosting_account = {infrastructure}\nstate_backend = {infrastructure}\ninfrastructure = [{infrastructure}]\n{acme}",
        listen = setup.listen,
        chain = path_text(&tls.chain)?,
        key = path_text(&tls.key)?,
        state = path_text(broker)?,
        encryption = quoted(setup.at_rest_encryption.as_deref().unwrap_or_default()),
        operator = quoted(&setup.operator),
        jurisdiction = quoted(&setup.jurisdiction),
        infrastructure = quoted(&setup.infrastructure),
        acme = tls.acme.as_deref().unwrap_or_default(),
    );
    rtk_broker::BrokerConfig::parse(&text).map_err(domain)?;
    Ok(text)
}
