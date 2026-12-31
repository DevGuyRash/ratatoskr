//! The partner organizations an administrator trusts beside their own (PRD §18.1: "trust between
//! orgs is explicit: pinned roots plus witnessed KT"): signing the list, installing it, and giving
//! it to every endpoint of an installation at its start.
//!
//! The list is one public file. The holder of the org's root signs it from the connection files
//! the partners' operators handed out ([`crate::org_root::partners`],
//! [`crate::founded_root::partners`]), and each machine of the org installs it ([`install`]). A new
//! list replaces the whole earlier one, so an empty one removes every partner.
use crate::{Error, Result, org_root, secret_confirmation::DeviceInput};
use rtk_crypto::SigningKey;
use rtk_proto::Signed;
pub use rtk_sdk::PARTNER_EXPOSURE;
use rtk_sdk::{Endpoint, PartnerList, provision::Connection};
use rtk_types::{HasOutcome, OrgId, Outcome, Timestamp};
use std::path::{Path, PathBuf};

/// The installed list in a state directory.
pub const FILE: &str = "partner-orgs.rce";
/// The largest list read: what a system installation keeps of one file.
const MAX_LIST: usize = rtk_broker::config::MAX_PARTNER_LIST;
/// How often a custodian looks whether its clock got to the date of the installed list.
const CLOCK_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "list of partner organizations")
}

/// The list in `bytes`, whose parts hold together. Whether its signature counts is for an endpoint
/// to say, which knows how the root of its org changed.
pub(crate) fn decode(bytes: &[u8]) -> Result<Signed<PartnerList>> {
    let list: Signed<PartnerList> = rtk_codec::from_slice(bytes)
        .map_err(|_| Error::malformed("list of partner organizations"))?;
    list.statement.validate().map_err(domain)?;
    Ok(list)
}

pub(crate) fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_LIST as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_LIST {
        return Err(Error::malformed(
            "size of the list of partner organizations",
        ));
    }
    Ok(Some(bytes))
}

/// Refuse `partner` where its handles would be those of the own organization, or of another of its
/// `partners`: whoever writes to a name would reach whom the partner chooses (§13.9).
pub(crate) fn require_own_domain<'a>(
    partner: &Connection,
    own: Option<&str>,
    partners: impl IntoIterator<Item = &'a Connection>,
) -> Result<()> {
    let Some(domain) = partner.domain() else {
        return Ok(());
    };
    if own.is_some_and(|own| own.eq_ignore_ascii_case(domain)) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this connection file claims the domain of your own organization: do not trust it, and ask its operator why it does",
        ));
    }
    if partners
        .into_iter()
        .filter(|other| other.broker.anchor.org != partner.broker.anchor.org)
        .filter_map(Connection::domain)
        .any(|other| other.eq_ignore_ascii_case(domain))
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "two different partners claim one domain, so nobody could say whom a name there means: find out whose it is and leave the other out",
        ));
    }
    Ok(())
}

/// Show the partners that `files` describe, sign them as the whole list of `org`, whose handles are
/// in the domain `own`, once a person confirmed it, and write the list to `out`.
pub(crate) async fn sign(
    input: &mut DeviceInput,
    org: OrgId,
    own: Option<&str>,
    root: &SigningKey,
    files: &[PathBuf],
    out: &Path,
) -> Result<()> {
    let partners = files
        .iter()
        .map(|file| crate::connection::read(file))
        .collect::<Result<Vec<_>>>()?;
    for partner in &partners {
        require_own_domain(partner, own, &partners)?;
    }
    let list = PartnerList {
        org,
        partners,
        issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
    };
    list.validate().map_err(domain)?;
    org_root::confirmed(input, rendered(&list)?).await?;
    let shown = list
        .partners
        .iter()
        .map(|partner| {
            Ok(serde_json::json!({
                "organization": partner.broker.anchor.org,
                "domain": partner.domain(),
                "fingerprint": partner.fingerprint().map_err(domain)?,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let signed = list
        .sign(root, rtk_env::Clock::now(&rtk_env::SystemClock))
        .map_err(domain)?;
    let bytes = rtk_codec::to_vec(&signed).map_err(domain)?;
    if bytes.len() > MAX_LIST {
        return Err(Error::malformed(
            "size of the list of partner organizations",
        ));
    }
    let out = std::path::absolute(out)?;
    org_root::write(&out, &bytes)?;
    org_root::print(&serde_json::json!({
        "organization": org,
        "partners": shown,
        "list": out,
        "steps": "On every machine of this organization, run `rtk install --partner-orgs <list>` and restart its daemon; for a system installation, run `rtkd install --system --partner-orgs <service>=<list>`. The partner's operator does the same with a list that names this organization, and the two servers have to peer.",
    }))
}

fn rendered(list: &PartnerList) -> Result<String> {
    if list.partners.is_empty() {
        return Ok(format!(
            "The organization {} trusts no partner organization any more. Install this list on every machine before removing the peer. This does not remove members from shared spaces.",
            list.org
        ));
    }
    let mut text = format!(
        "The organization {} trusts these partner organizations, and no others. Compare each fingerprint with what its operator tells you in person or by phone. {} {}",
        list.org,
        PARTNER_EXPOSURE,
        rtk_sdk::GUEST_ROUTE
    );
    for partner in &list.partners {
        text.push_str(&format!("\n{}", line(partner)?));
    }
    Ok(text)
}

fn line(partner: &Connection) -> Result<String> {
    let watched = if partner.kt.witnesses.is_member_operated() {
        "nobody but its operator watches its log".to_owned()
    } else {
        format!(
            "{} witnesses watch its log",
            partner.kt.witnesses.witnesses.len()
        )
    };
    Ok(format!(
        "{} ({}) at {}: {watched}. Fingerprint: {}",
        partner.domain().unwrap_or("no domain"),
        partner.broker.anchor.org,
        partner.broker.endpoint,
        partner.fingerprint().map_err(domain)?,
    ))
}

/// Put the signed list in `file` in the place of the one in `state`. The daemon there takes it on
/// at its next start.
pub fn install(state: &Path, file: &Path) -> Result<()> {
    let bytes = read(file)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "list of partner organizations"))?;
    install_bytes(state, &bytes)
}

/// Fetch from the pinned broker, then follow the same replacement rules as a local file.
pub async fn fetch(state: &Path) -> Result<()> {
    let connection = crate::connection::pinned(state)?.ok_or_else(|| {
        Error::refused(
            Outcome::NotFound,
            "connect this machine to its server first",
        )
    })?;
    let list = PartnerList::fetch(&connection, std::sync::Arc::new(rtk_env::SystemClock))
        .await
        .map_err(domain)?;
    install_bytes(state, &rtk_codec::to_vec(&list).map_err(domain)?)
}

/// Explicit opt-in to public distribution, separate from local installation.
pub fn publish(layout: &crate::server::Layout) -> Result<()> {
    layout.require_own_broker()?;
    let operator = layout.operator();
    let lock = std::fs::File::options()
        .create(true)
        .append(true)
        .open(operator.join("partner-orgs.lock"))?;
    lock.lock()?;
    let bytes = read(&operator.join(FILE))?.ok_or_else(|| {
        Error::refused(
            Outcome::NotFound,
            "install the signed list for the operator first",
        )
    })?;
    let public = rtk_broker::config::PUBLIC_PARTNERS;
    let broker = layout.broker();
    check_install(
        &layout.read_connection()?.broker.anchor,
        &decode(&bytes)?,
        read(&broker.join(public))?.as_deref(),
    )?;
    crate::connection::replace(&broker, public, &bytes)?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Operator,
        "published the signed list of partner connections for public download"
    );
    Ok(())
}

fn install_bytes(state: &Path, bytes: &[u8]) -> Result<()> {
    let list = decode(bytes)?;
    let anchor = crate::endpoint::partner_anchor(state)?.ok_or_else(|| {
        Error::refused(
            Outcome::NotFound,
            "this state directory belongs to no organization yet: connect it with `rtk connect`, or start it with `rtk up`, first",
        )
    })?;
    let lock = std::fs::File::options()
        .create(true)
        .append(true)
        .open(state.join("partner-orgs.lock"))?;
    lock.lock()?;
    check_install(&anchor, &list, read(&state.join(FILE))?.as_deref())?;
    crate::connection::replace(state, FILE, bytes)
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn check_service(
    broker: Option<&[u8]>,
    bytes: &[u8],
    previous: Option<&[u8]>,
) -> Result<()> {
    let list = decode(bytes)?;
    let broker = broker.ok_or_else(|| {
        Error::refused(
            Outcome::NotFound,
            "configure the service's broker before installing partner organizations",
        )
    })?;
    let provision = crate::endpoint::decode_remote_provision(broker)?;
    check_install(&provision.anchor, &list, previous)
}

fn check_install(
    anchor: &rtk_sdk::local_broker::TrustAnchor,
    list: &Signed<PartnerList>,
    previous: Option<&[u8]>,
) -> Result<()> {
    if list.statement.org != anchor.org {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "another organization signed this list, so it says nothing about whom this one trusts",
        ));
    }
    list.verify(&anchor.root).map_err(|_| {
        Error::refused(
            Outcome::SignatureInvalid,
            "partner list signature under the installed organization root",
        )
    })?;
    let old = previous.and_then(|bytes| decode(bytes).ok());
    list.statement.check_update(old.as_ref().map(|l| &l.statement), rtk_env::Clock::now(&rtk_env::SystemClock))
        .map_err(|error| Error::refused(error.outcome(), "check both clocks and sign a newer partner list. To clear an accepted future date, install a freshly signed empty list first"))
}

/// The list installed in `state`. One that cannot be read trusts nobody and is told in the log: the
/// daemon has the own organization's work to do without it.
pub(crate) fn installed(state: &Path) -> Result<Option<Signed<PartnerList>>> {
    read(&state.join(FILE))?
        .map(|bytes| decode(&bytes))
        .transpose()
}

pub(crate) fn readable(list: Result<Option<Signed<PartnerList>>>) -> Option<Signed<PartnerList>> {
    list.unwrap_or_else(|error| {
        tracing::warn!(target: "rtk_service", %error, "the installed list of partner organizations cannot be read, so nobody of another organization is trusted: install it again with `rtk install --partner-orgs`");
        None
    })
}

/// What the administrator installed by now for the daemon whose state is `state`. A service has its
/// own copy only from its start.
fn installed_now(state: &Path) -> Option<Signed<PartnerList>> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    match crate::service::administered(state) {
        Ok(None) => {}
        Ok(Some(service)) => return readable(crate::service::partner_list(service)),
        Err(error) => return readable(Err(error)),
    }
    readable(installed(state))
}

/// The list an endpoint and the agents of its installation go by.
#[derive(Clone)]
pub(crate) enum Listed {
    /// The one installed at the start, if any. Another one counts from the next start.
    AtStart(Option<Signed<PartnerList>>),
    /// That one was dated ahead of the clock, so whatever is installed in this state directory
    /// when it is asked for. The administrator may have cleared the wrong date since.
    Now(PathBuf),
}

impl Listed {
    pub(crate) fn at_start(state: &Path, now: Timestamp) -> Self {
        match readable(installed(state)) {
            Some(list) if list.statement.dated_ahead(now) => Self::Now(state.to_owned()),
            list => Self::AtStart(list),
        }
    }

    pub(crate) fn list(&self) -> Option<Signed<PartnerList>> {
        match self {
            Self::AtStart(list) => list.clone(),
            Self::Now(state) => installed_now(state),
        }
    }
}

/// What `installed` gives as soon as that is not, or no longer, a list dated ahead of `now`.
pub(crate) async fn once_dated(
    installed: impl Fn() -> Option<Signed<PartnerList>>,
    now: impl Fn() -> Timestamp,
) -> Option<Signed<PartnerList>> {
    loop {
        tokio::time::sleep(CLOCK_RETRY).await;
        let list = installed();
        if !list
            .as_ref()
            .is_some_and(|list| list.statement.dated_ahead(now()))
        {
            return list;
        }
    }
}

/// Have `endpoint` trust the partners of `list` and no others. A list that does not count leaves it
/// without partners, which `rtk daemon status` tells, and keeps nothing else from starting.
pub(crate) async fn trust(endpoint: &Endpoint, list: Option<Signed<PartnerList>>) -> Result<()> {
    let Err(error) = endpoint.trust_partners(list).await else {
        return Ok(());
    };
    if endpoint.partners().await.map_err(domain)?.is_ok() {
        // The list was not judged at all, so an earlier one could still count.
        return Err(domain(error));
    }
    tracing::warn!(target: "rtk_service", outcome = %error.outcome(), "the installed list of partner organizations does not count: nobody of another organization is trusted");
    Ok(())
}

/// The custodian host has its own connection file. A daemon's judgment
/// of the list or of changes to the home root never replaces this check.
pub(crate) fn verify_custodian_list(
    home: &crate::endpoint::RemoteBrokerProvision,
    list: &Signed<PartnerList>,
) -> Result<()> {
    let root = home.anchor.org_root().map_err(domain)?;
    if root.org() != list.statement.org || root.is_compromised() {
        return Err(Error::denied(
            "the partner list must be signed by this custodian's organization",
        ));
    }
    let signed = list.verify(&root.key()).map_err(domain)?;
    signed.validate().map_err(domain)?;
    signed
        .check_update(None, rtk_env::Clock::now(&rtk_env::SystemClock))
        .map_err(domain)?;
    for partner in &signed.partners {
        require_own_domain(partner, root.namespace(), &signed.partners)?;
    }
    Ok(())
}

/// Install the host's broker and the partner list signed under its
/// independent root. The list is replaced only on a fresh start.
pub async fn pin_custodian(
    custodian: &rtk_custodian::Custodian,
    home: &crate::endpoint::RemoteBrokerProvision,
    list: Signed<PartnerList>,
) -> Result<()> {
    verify_custodian_list(home, &list)?;
    custodian.pin_feed(home.broker).map_err(domain)?;
    // What was accepted from a partner's server under an earlier key goes on.
    for partner in &list.statement.partners {
        custodian
            .follow_history(partner.broker.broker, &partner.broker.server_rotations)
            .await
            .map_err(domain)?;
    }
    let pins = list
        .statement
        .partners
        .into_iter()
        .map(|p| {
            Ok((
                p.broker.broker,
                crate::connection::recipient_pins(&p.broker, p.kt)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    custodian
        .pin_partners(home.anchor.org, pins)
        .map_err(domain)
}

/// Pin the host's broker, and the partners `installed` lists, when the custodian starts. A list that
/// does not count leaves it without partners, and the own organization's secrets are served all the
/// same. While the list is dated ahead of this machine's clock, what is installed is read again until
/// it can count, unless `stop` ends the custodian before.
pub async fn pin_at_start(
    custodian: &rtk_custodian::Custodian,
    home: &crate::endpoint::RemoteBrokerProvision,
    installed: impl Fn() -> Result<Option<Signed<PartnerList>>> + Send + 'static,
    stop: tokio_util::sync::CancellationToken,
) -> Result<()> {
    home.anchor.org_root().map_err(domain)?;
    custodian
        .pin_feed_history(home.broker, &home.server_rotations)
        .await
        .map_err(domain)?;
    let (custodian, home) = (custodian.clone(), home.clone());
    let check = async move |entry: Result<Option<Signed<PartnerList>>>| {
        use rtk_env::log::{Step, note};
        let mut ahead = false;
        let result: Result<()> = async {
            if let Some(list) = entry? {
                ahead = list
                    .statement
                    .dated_ahead(rtk_env::Clock::now(&rtk_env::SystemClock));
                pin_custodian(&custodian, &home, list).await?;
                note!(
                    Info,
                    Step::Custodian,
                    "custodian accepted the signed partner list under its own root"
                );
            }
            Ok(())
        }
        .await;
        let outcome = result.err().map(|error| error.outcome());
        custodian.partner_refusal(outcome.clone());
        if let Some(outcome) = outcome {
            let retry = ahead && outcome == Outcome::PolicyInputStale;
            note!(
                Refused,
                Step::Custodian,
                "partner list did not pass the custodian's independent check",
                outcome,
                retry
            );
            return retry;
        }
        false
    };
    if check(installed()).await {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(CLOCK_RETRY) => if !check(installed()).await { return; },
                }
            }
        });
    }
    Ok(())
}
