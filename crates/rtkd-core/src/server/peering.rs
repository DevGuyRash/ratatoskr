//! Peering this server with a partner organization's (PRD §18.1): "pinned roots plus witnessed KT".
//!
//! Two operators each open their server to the other's ([`open`]), which makes one public file with
//! the address and the certificate authority of the peer listener. Each hands it over together with
//! the connection file, and [`add`] pins both. The connection file's fingerprint is what a person
//! compares. It covers the broker's key, with which a peer signs its greeting on every link, so a
//! replaced peering file leads to a link that never opens.
//!
//! ```text
//! DIR/peering.toml           what the operator hands to a partner; public
//! DIR/broker/peering/        this server's certificate for its peers, and its authority
//! DIR/broker/peering/<org>/  what it pins of one partner
//! ```
//!
//! The peers' part of `broker.toml` is written anew from these directories after each change. The
//! broker reads it at its next start.
use super::{Layout, issue_as, path_text, quoted, upkeep};
use crate::{Error, Result, connection::replace, ops::domain};
use rtk_broker::{LogSource, PeerKt};
use rtk_sdk::provision::Connection;
use rtk_types::{OrgId, Outcome};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};

const PEERING: &str = "peering.toml";
const DIRECTORY: &str = "peering";
/// Where this server's peer listener listens.
const LISTEN: &str = "listen";
const MARK: &str =
    "# Partner servers. `rtkd server peer` writes everything below this line anew.\n";
const MAX_FILE: u64 = 64 * 1024;

/// How a partner's broker reaches this one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Peering {
    version: u32,
    organization: String,
    /// The name its certificate is for.
    name: String,
    address: SocketAddr,
    /// PEM.
    certificate_authority: String,
}

impl Layout {
    /// What the operator hands to a partner beside the connection file.
    pub fn peering(&self) -> PathBuf {
        self.root.join(PEERING)
    }
    fn peers(&self) -> PathBuf {
        self.broker().join(DIRECTORY)
    }
    fn peer(&self, org: OrgId) -> PathBuf {
        self.peers()
            .join(data_encoding::HEXLOWER.encode(org.as_bytes()))
    }
}

/// Have this server listen for partners' servers at `listen`, which they reach as `address`.
pub fn open(layout: &Layout, listen: SocketAddr, address: SocketAddr) -> Result<()> {
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Operator,
        "preparing the server to accept pinned partner connections"
    );
    let connection = layout.read_connection()?;
    let name = own_name(&connection)?;
    let peers = layout.peers();
    rtk_ipc::ensure_secure_socket_dir(&peers)?;
    issue_for_peers(&peers, &name)?;
    replace(&peers, LISTEN, listen.to_string().as_bytes())?;
    let peering = Peering {
        version: 1,
        organization: connection.broker.anchor.org.to_string(),
        name,
        address,
        certificate_authority: std::fs::read_to_string(peers.join("ca.pem"))?,
    };
    let text = toml::to_string(&peering).map_err(|_| Error::malformed("peering file"))?;
    replace(&layout.root, PEERING, text.as_bytes())?;
    configure(layout)
}

pub(super) fn own_name(connection: &Connection) -> Result<String> {
    let domain = connection
        .domain()
        .ok_or_else(|| Error::malformed("the organization's domain"))?;
    Ok(format!("peer.{domain}"))
}

/// A certificate for both ends of a link: this server answers peers with it and calls them with it.
fn issue_for_peers(peers: &Path, name: &str) -> Result<()> {
    let both = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    issue_as(peers, name, both).map(drop)
}

/// Renew the certificate for peers, if this server has one. They pin its authority, so nothing has
/// to be handed out again.
pub(super) fn renew(layout: &Layout) -> Result<bool> {
    if !layout.peers().join(LISTEN).try_exists()? {
        return Ok(false);
    }
    issue_for_peers(&layout.peers(), &own_name(&layout.read_connection()?)?)?;
    Ok(true)
}

/// Peer with the server of the organization in the file `connection`, once the person said that
/// `fingerprint` is the one its operator told them, at the place its `peering` file names.
pub async fn add(
    layout: &Layout,
    connection: &Path,
    peering: &Path,
    fingerprint: &str,
) -> Result<Connection> {
    let own = layout.read_connection()?;
    if !layout.peers().join(LISTEN).try_exists()? {
        return Err(Error::refused(
            Outcome::NotFound,
            "this server does not listen for partners yet: run `rtkd server peer open` first",
        ));
    }
    let partner = crate::connection::read(connection)?;
    if !partner.matches(fingerprint).map_err(domain)? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the fingerprint is not this connection file's. Do not use it: somebody may have replaced it",
        ));
    }
    let anchor = &partner.broker.anchor;
    if anchor.org == own.broker.anchor.org {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is your own organization's connection file",
        ));
    }
    let others = partners(layout)?;
    let others = others.iter().map(|(_, other)| other);
    crate::partners::require_own_domain(&partner, own.domain(), others)?;
    if partner.kt.witnesses.is_member_operated() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "nobody but its operator watches this partner's transparency log, and servers peer only over a witnessed one (PRD §18.1): its operator adds independent witnesses with `rtkd server witnesses` and sends the new connection file",
        ));
    }
    let reached = read_peering(peering)?;
    if reached.organization != anchor.org.to_string() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the peering file is another organization's than the connection file",
        ));
    }
    rtk_sdk::provision::certificate_from_pem(&reached.certificate_authority).map_err(domain)?;
    let (checkpoint, _) = upkeep::reach(&partner).await.map_err(|_| {
        Error::refused(
            Outcome::TargetUnavailable,
            "the partner's server does not answer at the address in its connection file: it has to run while you add it",
        )
    })?;
    let log = PeerKt {
        origin: partner.kt.origin.clone(),
        log_key: partner.kt.log_key.clone(),
        witnesses: partner.kt.witnesses.clone(),
        checkpoint,
        source: Some(LogSource {
            origin: partner.broker.origin(),
            ca: partner.broker.ca.clone(),
            addresses: partner.broker.addresses.clone(),
        }),
    };
    let directory = layout.peer(anchor.org);
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let logs = BTreeMap::from([(anchor.org, log)]);
    let anchor = rtk_codec::to_vec(anchor).map_err(domain)?;
    replace(&directory, "anchor.rce", &anchor)?;
    replace(
        &directory,
        "kt.rce",
        &rtk_codec::to_vec(&logs).map_err(domain)?,
    )?;
    replace(
        &directory,
        "ca.pem",
        reached.certificate_authority.as_bytes(),
    )?;
    replace(&directory, PEERING, &std::fs::read(peering)?)?;
    // Written last: a partner counts once its connection file is here.
    let text = partner.to_toml().map_err(domain)?;
    replace(&directory, super::CONNECTION, text.as_bytes())?;
    configure(layout)?;
    Ok(partner)
}

fn read_peering(path: &Path) -> Result<Peering> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_FILE)
        .read_to_string(&mut text)?;
    let peering: Peering =
        toml::from_str(&text).map_err(|_| Error::malformed("the partner's peering file"))?;
    // The name becomes part of an address.
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
    if peering.version != 1 || peering.name.is_empty() || !peering.name.chars().all(plain) {
        return Err(Error::malformed("the partner's peering file"));
    }
    Ok(peering)
}

/// Peer with the server of `org` no longer.
pub fn remove(layout: &Layout, org: OrgId) -> Result<()> {
    layout.require()?;
    let directory = layout.peer(org);
    if !directory.try_exists()? {
        return Err(Error::refused(
            Outcome::NotFound,
            "this server does not peer with that organization's",
        ));
    }
    // It stops counting before anything else of it goes.
    match std::fs::remove_file(directory.join(super::CONNECTION)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    configure(layout)?;
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

/// The connection files of the partners this server peers with, each with its directory.
pub(super) fn partners(layout: &Layout) -> Result<Vec<(PathBuf, Connection)>> {
    let entries = match std::fs::read_dir(layout.peers()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut partners = Vec::new();
    for entry in entries {
        let entry = entry?;
        // This server's own certificate lies beside what it pins of its partners.
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let directory = entry.path();
        let file = directory.join(super::CONNECTION);
        if file.try_exists()? {
            partners.push((directory, crate::connection::read(&file)?));
        }
    }
    partners.sort_by_key(|(directory, _)| directory.clone());
    Ok(partners)
}

/// Write what the broker is told of its partners.
fn configure(layout: &Layout) -> Result<()> {
    let rearranged = || {
        Error::refused(
            Outcome::PolicyDenied,
            "broker.toml was rearranged: it names peers of its own, or its trust anchors are not on one line. Put that right and repeat this",
        )
    };
    let text = std::fs::read_to_string(layout.broker_configuration())?;
    let own = text.split_once(MARK).map_or(&*text, |(own, _)| own);
    let config = rtk_broker::BrokerConfig::parse(own).map_err(domain)?;
    if config.federation.is_some() {
        return Err(rearranged());
    }
    let mut anchors = Vec::new();
    for anchor in &config.trust.anchors {
        if !anchor.starts_with(DIRECTORY) {
            anchors.push(path_text(anchor)?);
        }
    }
    let mut section = String::new();
    for (directory, partner) in partners(layout)? {
        let name = directory
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error::malformed("partner directory"))?;
        let at = |file: &str| quoted(&format!("{DIRECTORY}/{name}/{file}"));
        let peering = read_peering(&directory.join(PEERING))?;
        anchors.push(at("anchor.rce"));
        section.push_str(&format!(
            "\n[[federation.peers]]\nkey = \"{key}\"\nname = {peer}\naddress = \"{address}\"\nca = {ca}\norgs = [\"{org}\"]\nhandle_domains = [{domains}]\nkt = {kt}\n",
            key = data_encoding::HEXLOWER.encode(&partner.broker.broker.to_bytes()),
            peer = quoted(&peering.name),
            address = peering.address,
            ca = at("ca.pem"),
            org = partner.broker.anchor.org,
            domains = partner.domain().map(quoted).unwrap_or_default(),
            kt = at("kt.rce"),
        ));
    }
    let mut lines = 0;
    let mut text = String::new();
    for line in own.split_inclusive('\n') {
        if line.starts_with("anchors = [") && line.trim_end().ends_with(']') {
            lines += 1;
            text.push_str(&format!("anchors = [{}]\n", anchors.join(", ")));
        } else {
            text.push_str(line);
        }
    }
    if lines != 1 {
        return Err(rearranged());
    }
    // A broker does not start with a peer listener and no peer.
    if !section.is_empty() {
        let listen = std::fs::read_to_string(layout.peers().join(LISTEN))?;
        let listen: SocketAddr = listen
            .trim()
            .parse()
            .map_err(|_| Error::malformed("the peer listener's address"))?;
        text.push_str(MARK);
        text.push_str(&format!(
            "[federation]\nlisten = \"{listen}\"\ntls_cert = \"{DIRECTORY}/tls.pem\"\ntls_key = \"{DIRECTORY}/tls-key.pem\"\n{section}"
        ));
    }
    rtk_broker::BrokerConfig::parse(&text).map_err(domain)?;
    replace(&layout.broker(), "broker.toml", text.as_bytes())
}
