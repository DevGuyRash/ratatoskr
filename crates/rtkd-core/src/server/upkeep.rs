//! Keeping a server: what it is and whether members reach it, its certificate, its witnesses, and
//! copies of it (PRD §7.6, §19).
use super::{Layout, Standing, issue};
use crate::{Error, Result, ops::domain};
use rtk_env::log::{Step, note};
use rtk_kt::WitnessRecord;
use rtk_sdk::provision::{Connection, WitnessRoute};
use rtk_types::{Outcome, Timestamp};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

/// Where the heads the witnesses signed are kept. They have to outlive the state they vouch for, so
/// an ordinary backup leaves them out and says so.
pub(super) const WITNESSED: &str = "witnessed";

impl Layout {
    pub fn read_connection(&self) -> Result<Connection> {
        self.require()?;
        crate::connection::read(&self.connection())
    }
}

/// One thing an operator should know about their server.
pub struct Finding {
    pub state: State,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Good,
    /// A choice that is the operator's, and that members can see.
    Notable,
    /// Members cannot use the server, or soon cannot.
    Broken,
}
impl State {
    fn broken_unless(good: bool) -> Self {
        if good { Self::Good } else { Self::Broken }
    }
    fn notable_unless(good: bool) -> Self {
        if good { Self::Good } else { Self::Notable }
    }
}

fn day(at: Timestamp) -> String {
    i64::try_from(at.as_millis() / 1000)
        .ok()
        .and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
        .map(|at| at.date().to_string())
        .unwrap_or_default()
}

/// What is right and wrong with the server, ending with whether its broker answers as members
/// reach it.
pub async fn check(layout: &Layout) -> Result<(Connection, Vec<Finding>)> {
    use rtk_env::Clock;
    let connection = layout.read_connection()?;
    let config = rtk_broker::BrokerConfig::load(&layout.broker_configuration()).map_err(domain)?;
    let mut findings = Vec::new();
    let mut found = |state: State, text: String| findings.push(Finding { state, text });
    let (state, text) = match layout.standing()? {
        Standing::Whole => (
            State::Good,
            "This is the server itself, tied to this disk and this machine. Before you change either, stop it and take it away with `rtkd server backup --final`. Afterwards is too late: the server would be closed for good.".into(),
        ),
        Standing::Copy(why) => (
            State::Broken,
            format!(
                "This is a copy of a server: {why}. It may miss what happened since, such as revocations. {}",
                if config.journal.object_store.is_some() {
                    format!("It does not run. {}", super::GOES_ON)
                } else {
                    format!("Members can read here and write nothing, and the operator's daemon stays off. {}", super::WAY_BACK)
                }
            ),
        ),
        Standing::Moved(moved) => (
            State::Broken,
            format!(
                "This server was moved into {} by a final backup. It runs where that was restored.",
                moved.to.display()
            ),
        ),
    };
    found(state, text);
    let broker = layout.broker();
    match rtk_sdk::local_broker::existing_identity(&broker) {
        Err(_) => found(
            State::Broken,
            "Cannot read broker.seed. The broker needs its original seed.".into(),
        ),
        Ok((key, log))
            if connection.broker.broker == key
                && connection.kt.log_key == log.log_key
                && connection.kt.vrf == log.vrf =>
        {
            found(
                State::Good,
                "The connection file names this broker's keys.".into(),
            )
        }
        Ok(_) => found(
            State::Broken,
            "The connection file names other keys than this broker has: nobody can join with it."
                .into(),
        ),
    }
    if connection.broker.behind_proxy != config.server.proxy_ca.is_some() {
        found(
            State::Broken,
            "The connection file and proxy_ca in broker.toml disagree about a proxy in front of the broker: nobody can connect. Run `rtkd server proxy` and hand the new connection file out.".into(),
        );
    }
    let now = rtk_env::SystemClock.now();
    // ACME can supersede the bootstrap file or run without one.
    if config.acme.is_none() {
        let chain = config.state_path(&config.server.tls_cert);
        found_certificate(
            &mut found,
            "The certificate on disk",
            file_expiry(&chain),
            now,
            "replace it and restart. For a server with its own authority use `rtkd server certificate`.",
        );
    }
    let witnesses = &connection.kt.witnesses;
    found(
        State::notable_unless(!witnesses.is_member_operated()),
        if witnesses.is_member_operated() {
            "No independent witness watches the transparency log: spaces here are sealed, never host-confidential.".into()
        } else {
            format!(
                "{} of {} independent witnesses have to co-sign the transparency log.",
                witnesses.k,
                witnesses.witnesses.len()
            )
        },
    );
    let (state, text) = match (&config.journal.object_store, witnesses.is_member_operated()) {
        (None, _) => (
            State::Notable,
            "The journals are on this server's own disk: if that is lost, the server is. Only a new server can keep them in an object store, with `rtkd server init --journals`.".into(),
        ),
        (Some(store), true) => (
            State::Notable,
            format!(
                "The journals are in the object store at {}. If the disk is lost, only independent witnesses can show that they are complete, and there are none: add them with `rtkd server witnesses`.",
                store.endpoint
            ),
        ),
        (Some(store), false) => (
            State::Good,
            format!(
                "The journals are in the object store at {}. With them, a backup and the latest `rtkd server heads`, the server comes back after its disk is lost.",
                store.endpoint
            ),
        ),
    };
    found(state, text);
    let partners = super::peering::partners(layout)?;
    if !partners.is_empty() {
        let names: Vec<_> = partners
            .iter()
            .map(|(_, partner)| {
                format!(
                    "{} ({})",
                    partner
                        .domain()
                        .unwrap_or("an organization without a domain"),
                    partner.broker.anchor.org
                )
            })
            .collect();
        let chain = layout.broker().join("peering/tls.pem");
        found_certificate(
            &mut found,
            "The partner certificate on disk",
            file_expiry(&chain),
            now,
            "renew it with `rtkd server certificate` and restart.",
        );
        let live = partner_expiry(layout, &config, &connection).await;
        found_certificate(
            &mut found,
            &format!("The certificate served to {}", names.join(", ")),
            live,
            now,
            "renew it with `rtkd server certificate` if needed and restart.",
        );
    }
    let statement = rtk_broker::operator_statement(&config.operator);
    let storage = statement.storage();
    if storage.qualified() {
        found(State::Good, format!("{storage} Operator declaration only."));
    } else {
        found(
            State::Notable,
            format!(
                "{storage} To claim §19 storage protection, set encryption_layer to volume or storage-layer, specify the actual method in at_rest_encryption and set backup_retention_days. Use none for no encryption."
            ),
        );
    }
    let undeclared = std::fs::read_to_string(layout.broker_configuration())?
        .matches(super::UNDECLARED)
        .count();
    if undeclared > 0 {
        found(
            State::Notable,
            format!(
                "{undeclared} answers about retention, encryption and legal demands in {} say \"{}\". Members read them.",
                layout.broker_configuration().display(),
                super::UNDECLARED
            ),
        );
    }
    let answer = reach(&connection).await;
    found(
        State::broken_unless(answer.is_ok()),
        match answer {
            Ok(_) => format!(
                "The broker answers at {} with its own log, as members see it.",
                connection.broker.endpoint
            ),
            Err(_) => format!(
                "The broker does not answer at {}. If it runs, look at its certificate, the listening address and the way there.",
                connection.broker.endpoint
            ),
        },
    );
    if let Ok((_, until)) = &answer {
        found_certificate(
            &mut found,
            "The certificate served to members",
            Ok(*until),
            now,
            if config.acme.is_some() {
                "check ACME renewal."
            } else {
                "renew it if needed and restart the broker."
            },
        );
    }
    if let Ok((note, _)) = answer
        && !witnesses.is_member_operated()
    {
        let signed = rtk_kt::evaluate_freshness(
            &note,
            None,
            &[],
            witnesses,
            now,
            config.security_bounds().map_err(domain)?.kt_max_staleness(),
            &connection.kt.origin,
            &connection.kt.log_key,
        )
        .and_then(|freshness| freshness.require_fresh(now).map(drop));
        found(
            State::broken_unless(signed.is_ok()),
            match signed {
                Ok(()) => "Enough witnesses signed the log as it is now.".into(),
                Err(_) => "Too few witnesses signed the log as it is now, and until they do, members accept nobody new. After a change that takes them up to a minute. If it stays so, ask their operators whether the witnesses run and can be reached from here.".into(),
            },
        );
    }
    Ok((connection, findings))
}

fn file_expiry(chain: &Path) -> Result<Timestamp> {
    let text = std::fs::read_to_string(chain)?;
    let leaf = text
        .split_inclusive("-----END CERTIFICATE-----")
        .next()
        .unwrap_or_default();
    let der = rtk_sdk::provision::certificate_from_pem(leaf).map_err(domain)?;
    rtk_net::tls::certificate_expiry(&der).map_err(domain)
}

fn found_certificate(
    found: &mut impl FnMut(State, String),
    what: &str,
    expiry: Result<Timestamp>,
    now: Timestamp,
    action: &str,
) {
    let Ok(until) = expiry else {
        found(State::Broken, format!("{what} could not be checked."));
        return;
    };
    let good = until.saturating_since(now) > rtk_types::DurationMs::from_days(30);
    let mut text = format!("{what} expires on {}.", day(until));
    if !good {
        text.push_str(&format!(" Within 30 days or expired: {action}"));
    }
    found(State::broken_unless(good), text);
}

// TLS 1.3 authenticates the listener before it requires a partner's client proof.
// Read only that server certificate. No peer session or request is needed.
async fn partner_expiry(
    layout: &Layout,
    config: &rtk_broker::BrokerConfig,
    connection: &Connection,
) -> Result<Timestamp> {
    let listen = config
        .federation
        .as_ref()
        .ok_or_else(|| Error::malformed("peer listener"))?
        .listen;
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let name = super::peering::own_name(connection)?;
    let destination = rtk_net::Destination::parse(&format!("https://{name}:{}/", listen.port()))
        .map_err(domain)?;
    let ca = std::fs::read_to_string(layout.broker().join("peering/ca.pem"))?;
    let der = rtk_sdk::provision::certificate_from_pem(&ca).map_err(domain)?;
    let network = crate::endpoint::pinned_network(&destination, der, vec![ip], None)?;
    network
        .connect_https(destination, Default::default(), Default::default())
        .await
        .and_then(|tls| tls.peer_certificate_expiry())
        .map_err(domain)
}

/// Read the log's head the way a member's machine does: its address, its certificate, its key.
pub(super) async fn reach(connection: &Connection) -> Result<(rtk_kt::CheckpointNote, Timestamp)> {
    let destination =
        rtk_net::Destination::parse(&format!("{}/v1/kt/checkpoint", connection.broker.origin()))
            .map_err(domain)?;
    let network = crate::endpoint::pinned_network(
        &destination,
        connection.broker.ca.clone(),
        connection.broker.addresses.clone(),
        None,
    )?;
    let limits = rtk_net::Limits {
        absolute: rtk_types::DurationMs::from_secs(15),
        response_bytes: 64 * 1024,
        ..Default::default()
    };
    let tls = network
        .connect_https(
            destination.clone(),
            limits,
            rtk_net::SendProgress::default(),
        )
        .await
        .map_err(domain)?;
    let expiry = tls.peer_certificate_expiry().map_err(domain)?;
    let response = tls
        .send_http(
            rtk_net::HttpRequest::new(
                http::Method::GET,
                destination,
                zeroize::Zeroizing::new(Vec::new()),
            ),
            limits,
        )
        .await
        .map_err(domain)?;
    if response.status != http::StatusCode::OK {
        return Err(Error::refused(Outcome::TargetUnavailable, "broker log"));
    }
    let note = rtk_kt::CheckpointNote::from_note(response.body.to_vec()).map_err(domain)?;
    note.verify_log_signature(&connection.kt.log_key)
        .map_err(domain)?;
    Ok((note, expiry))
}

/// Replace the certificate of a server with an authority of its own. Members keep trusting that
/// authority, so nothing has to be handed out again.
pub fn renew_certificate(layout: &Layout) -> Result<()> {
    let connection = layout.read_connection()?;
    let peers = super::peering::renew(layout)?;
    if !layout.broker().join("ca-key.pem").try_exists()? {
        if peers {
            return Ok(());
        }
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this server's certificate is not from an authority of its own: renew it where it comes from",
        ));
    }
    let destination = rtk_net::Destination::parse(&connection.broker.endpoint).map_err(domain)?;
    issue(&layout.broker(), destination.host())?;
    Ok(())
}

/// After the operator's daemon took on another root (`rtkd org-root`, PRD §18.6): have the broker
/// pin it and the connection file name it. The old file would have everyone who joins with it trust
/// the root that was given up. Returns the new connection when there was anything to change.
pub fn follow_root(layout: &Layout) -> Result<Option<Connection>> {
    let mut connection = layout.read_connection()?;
    let Some(held) = crate::connection::pinned(&layout.operator())? else {
        return Ok(None);
    };
    // The daemon takes a replacement on when it starts, which is after the broker did.
    let anchor = crate::founded_root::replaced_anchor(&layout.operator())?
        .filter(|new| new.generation >= held.broker.anchor.generation)
        .unwrap_or(held.broker.anchor);
    let pinned: rtk_broker::TrustAnchor =
        rtk_codec::from_slice(&std::fs::read(layout.broker().join(super::TRUST))?)
            .map_err(domain)?;
    let same = |other: &rtk_broker::TrustAnchor| {
        other.root == anchor.root
            && other.generation == anchor.generation
            && other.signers == anchor.signers
            && other.authorities == anchor.authorities
    };
    if same(&connection.broker.anchor) && same(&pinned) {
        return Ok(None);
    }
    if anchor.org != connection.broker.anchor.org {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the operator's daemon belongs to another organization than this server",
        ));
    }
    connection.broker.anchor = anchor;
    let text = connection.to_toml().map_err(domain)?;
    crate::connection::replace(
        &layout.broker(),
        super::TRUST,
        &rtk_codec::to_vec(&connection.broker.anchor).map_err(domain)?,
    )?;
    crate::connection::write(&layout.operator(), &connection)?;
    crate::connection::replace(&layout.root, super::CONNECTION, text.as_bytes())?;
    Ok(Some(connection))
}

/// After `proxy_ca` was set or taken out of the broker's configuration: have the connection file say
/// whether a proxy ends TLS, and which `authority` its certificate chains to. A machine that has the
/// earlier file can open no session any more (§4.9).
pub fn follow_proxy(layout: &Layout, authority: Option<&Path>) -> Result<Connection> {
    let mut connection = layout.read_connection()?;
    let config = rtk_broker::BrokerConfig::load(&layout.broker_configuration()).map_err(domain)?;
    connection.broker.behind_proxy = config.server.proxy_ca.is_some();
    connection.broker.ca = super::read_authority(authority)?;
    let text = connection.to_toml().map_err(domain)?;
    crate::connection::write(&layout.operator(), &connection)?;
    crate::connection::replace(&layout.root, super::CONNECTION, text.as_bytes())?;
    note!(
        Info,
        Step::Session,
        "the connection file follows the proxy setting",
        behind_proxy = connection.broker.behind_proxy
    );
    Ok(connection)
}

/// An independent party's witness, as its operator describes it.
pub struct Witness {
    pub record: WitnessRecord,
    pub route: WitnessRoute,
}

/// Have `witnesses` co-sign this server's log and journals, `required` of them at least. Takes
/// effect for the broker at its next start, and for members once they connect with the new
/// connection file, whose fingerprint is another one.
pub fn set_witnesses(layout: &Layout, witnesses: Vec<Witness>, required: u8) -> Result<Connection> {
    configure_witnesses(layout, layout.read_connection()?, witnesses, required)
}

pub(super) fn configure_witnesses(
    layout: &Layout,
    mut connection: Connection,
    witnesses: Vec<Witness>,
    required: u8,
) -> Result<Connection> {
    let configuration = layout.broker_configuration();
    let config = rtk_broker::BrokerConfig::load(&configuration).map_err(domain)?;
    let records: Vec<_> = witnesses.iter().map(|w| w.record.clone()).collect();
    let mut policy =
        rtk_kt::WitnessPolicy::new(required, records, config.operator.independence.clone())
            .map_err(|_| {
                Error::refused(
                    Outcome::PolicyDenied,
                    "at least two witnesses have to be required, and that many given (PRD §7.6)",
                )
            })?;
    // The same party runs the identity authority, which is no independent witness either.
    policy.identity_authority_operator = Some(config.operator.independence.clone());
    policy.validate_pins().map_err(|_| {
        Error::refused(
            Outcome::PolicyDenied,
            "these witnesses are not independent of you or of each other, or a declaration does not verify",
        )
    })?;
    connection.kt.witnesses = policy.clone();
    connection.witness_routes.clear();
    let mut network = rtk_broker::witnessing::WitnessNetwork {
        ca: Vec::new(),
        internal_destinations: Vec::new(),
    };
    for witness in witnesses {
        let origin = rtk_sdk::provision::witness_origin(&witness.record).map_err(domain)?;
        if !witness.route.ca.is_empty() && !network.ca.contains(&witness.route.ca) {
            network.ca.push(witness.route.ca.clone());
        }
        if !witness.route.addresses.is_empty() {
            network
                .internal_destinations
                .push((origin.clone(), witness.route.addresses.clone()));
        }
        if witness.route != WitnessRoute::default() {
            connection.witness_routes.insert(origin, witness.route);
        }
    }
    let connection_text = connection.to_toml().map_err(domain)?;
    // What the witnesses signed stays apart from the state it vouches for (§19).
    rtk_ipc::ensure_secure_socket_dir(layout.root.join(WITNESSED))?;
    let (origin, retained_heads) = match layout.witnessing()? {
        Some(held) if held.policy == policy => (held.origin, held.retained_heads),
        // The heads that others signed say nothing about these witnesses.
        Some(held) => super::journals::next_log(&held)?,
        None => layout.first_log(connection.domain().unwrap_or("organization")),
    };
    let witnessing = rtk_broker::witnessing::JournalWitnessing {
        policy,
        origin,
        retained_heads,
        network,
    };
    let text = std::fs::read_to_string(&configuration)?;
    let text = if config.journal.witnessing.is_some() {
        text
    } else {
        let lines: Vec<_> = super::journals::SECTIONS
            .into_iter()
            .filter(|line| text.contains(line))
            .collect();
        let line = lines.first().copied().unwrap_or_default();
        if lines.len() != 1
            || text.matches(line).count() != 1
            || text.lines().any(|line| line.trim() == "[journal]")
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "broker.toml was rearranged: add `witnessing = \"witnessing.rce\"` under [journal] yourself and repeat this",
            ));
        }
        text.replace(
            line,
            &format!("[journal]\nwitnessing = \"witnessing.rce\"\n\n{line}"),
        )
    };
    let config = rtk_broker::BrokerConfig::parse(&text).map_err(domain)?;
    let file = config.state_path(
        config
            .journal
            .witnessing
            .as_deref()
            .unwrap_or(Path::new("")),
    );
    if file != layout.broker().join(super::journals::WITNESSING) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "broker.toml names a witnessing file of your own: change that one",
        ));
    }
    crate::connection::replace(
        &layout.broker(),
        super::journals::WITNESSING,
        &rtk_codec::to_vec(&witnessing).map_err(domain)?,
    )?;
    crate::connection::replace(&layout.broker(), "broker.toml", text.as_bytes())?;
    crate::connection::write(&layout.operator(), &connection)?;
    crate::connection::replace(&layout.root, super::CONNECTION, connection_text.as_bytes())?;
    Ok(connection)
}

/// Read a witness's record as `rtkd witness-configure` prints it.
pub fn read_witness(path: &Path, addresses: Vec<IpAddr>, ca: Option<&PathBuf>) -> Result<Witness> {
    let text = std::fs::read_to_string(path)?;
    let record: WitnessRecord = serde_json::from_str(&text).map_err(|_| {
        Error::malformed("witness record: use the file its operator sent, unchanged")
    })?;
    record.verify_declaration().map_err(domain)?;
    let ca = match ca {
        Some(path) => rtk_sdk::provision::certificate_from_pem(&std::fs::read_to_string(path)?)
            .map_err(domain)?,
        None => Vec::new(),
    };
    Ok(Witness {
        record,
        route: WitnessRoute { addresses, ca },
    })
}
