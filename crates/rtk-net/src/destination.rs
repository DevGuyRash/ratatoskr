use crate::error::{Error, ErrorKind, Result};
use rtk_types::{Param, defaults};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

/// Encrypted outbound protocols. `Smtp` and `Imap` require STARTTLS before use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    Https,
    Wss,
    Smtps,
    Imaps,
    Smtp,
    Imap,
    /// Native SSH; the custodian's SSH client authenticates the pinned host key.
    Ssh,
    /// PostgreSQL SSLRequest followed by mandatory TLS 1.3.
    Postgres,
}

impl Protocol {
    pub fn scheme(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Wss => "wss",
            Self::Smtps => "smtps",
            Self::Imaps => "imaps",
            Self::Smtp => "smtp",
            Self::Imap => "imap",
            Self::Ssh => "ssh",
            Self::Postgres => "postgresql",
        }
    }
    pub fn from_scheme(scheme: &str) -> Option<Self> {
        Some(match scheme {
            "https" => Self::Https,
            "wss" => Self::Wss,
            "smtps" => Self::Smtps,
            "imaps" => Self::Imaps,
            "smtp" => Self::Smtp,
            "imap" => Self::Imap,
            "ssh" => Self::Ssh,
            "postgresql" => Self::Postgres,
            _ => return None,
        })
    }
    pub fn default_port(self) -> u16 {
        match self {
            Self::Https | Self::Wss => 443,
            Self::Smtps => 465,
            Self::Imaps => 993,
            Self::Smtp => 25,
            Self::Imap => 143,
            Self::Ssh => 22,
            Self::Postgres => 5432,
        }
    }
}

/// Canonical origin; equality includes scheme and effective port.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Origin(String);
impl Origin {
    pub fn parse(input: &str) -> Result<Self> {
        let destination = Destination::parse(input)?;
        if destination.url.path() != "/" && !destination.url.path().is_empty()
            || destination.url.query().is_some()
        {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        Ok(destination.origin)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Parsed destination. Debug output deliberately omits the path and query.
#[derive(Clone)]
pub struct Destination {
    pub(crate) url: url::Url,
    protocol: Protocol,
    host: String,
    port: u16,
    origin: Origin,
}
impl std::fmt::Debug for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Destination").field(&self.origin).finish()
    }
}

impl Destination {
    /// Apply the deployment's C1 URL limit before the ordinary canonical parser.
    pub fn parse_with_defaults(
        input: &str,
        settings: &rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        Self::parse_bounded(input, settings.sink_url_max_length)
    }
    /// Parse *before* a URL library can erase numeric-IP, userinfo, case, or dot tricks.
    /// DNS names must already be lowercase IDNA A-labels. Unicode UI inputs may use
    /// `idna::domain_to_ascii_strict` before asking the operator to authorize the origin.
    pub fn parse(input: &str) -> Result<Self> {
        Self::parse_bounded(input, defaults::SINK_URL_MAX_LENGTH)
    }
    fn parse_bounded(input: &str, max_characters: u64) -> Result<Self> {
        if input.len() as u64 > max_characters.saturating_mul(4)
            || input.chars().count() as u64 > max_characters
        {
            return Err(Error::bound(
                ErrorKind::InvalidDestination,
                Param::SinkUrlMaxLength,
            ));
        }
        if input
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
            || input.contains('#')
        {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        let (scheme, rest) = input
            .split_once("://")
            .ok_or_else(|| Error::new(ErrorKind::InvalidDestination))?;
        let protocol = Protocol::from_scheme(scheme)
            .ok_or_else(|| Error::new(ErrorKind::InvalidDestination))?;
        let authority = rest.split(['/', '?']).next().unwrap_or_default();
        if authority.contains('@') {
            return Err(Error::new(ErrorKind::CredentialsInUrl));
        }
        let (raw_host, raw_port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .ok_or_else(|| Error::new(ErrorKind::InvalidDestination))?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .ok_or_else(|| Error::new(ErrorKind::InvalidDestination))?,
                )
            };
            (host, port)
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        if raw_host.is_empty()
            || raw_host.contains('%')
            || raw_host.ends_with('.')
            || raw_host.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err(Error::new(ErrorKind::NonCanonicalHost));
        }
        let host = if authority.starts_with('[') {
            let ip: Ipv6Addr = raw_host
                .parse()
                .map_err(|_| Error::new(ErrorKind::NonCanonicalHost))?;
            if embedded_v4(ip) || raw_host.contains('.') {
                return Err(Error::new(ErrorKind::NonCanonicalHost));
            }
            ip.to_string()
        } else {
            let normalized = idna::domain_to_ascii_strict(raw_host)
                .map_err(|_| Error::new(ErrorKind::NonCanonicalHost))?;
            if normalized != raw_host || raw_host.len() > 253 {
                return Err(Error::new(ErrorKind::NonCanonicalHost));
            }
            // WHATWG detects every non-canonical IPv4 spelling (including 127.1 and hex).
            match url::Host::parse(raw_host).map_err(|_| Error::new(ErrorKind::NonCanonicalHost))? {
                url::Host::Ipv4(ip) if ip.to_string() != raw_host => {
                    return Err(Error::new(ErrorKind::NonCanonicalHost));
                }
                url::Host::Domain(_)
                    if raw_host
                        .split('.')
                        .any(|label| label.is_empty() || label.len() > 63) =>
                {
                    return Err(Error::new(ErrorKind::NonCanonicalHost));
                }
                _ => {}
            }
            normalized
        };
        let port = if let Some(raw) = raw_port {
            let port: u16 = raw.parse().map_err(|_| Error::new(ErrorKind::PortDenied))?;
            if port == 0 || raw != port.to_string() {
                return Err(Error::new(ErrorKind::PortDenied));
            }
            port
        } else {
            protocol.default_port()
        };
        let authority = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let authority = if port == protocol.default_port() {
            authority
        } else {
            format!("{authority}:{port}")
        };
        let origin = Origin(format!("{}://{}", protocol.scheme(), authority));
        let mut url =
            url::Url::parse(input).map_err(|_| Error::new(ErrorKind::InvalidDestination))?;
        url.set_host(Some(&if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }))
        .map_err(|_| Error::new(ErrorKind::InvalidDestination))?;
        if url.as_str().chars().count() as u64 > max_characters {
            return Err(Error::bound(
                ErrorKind::InvalidDestination,
                Param::SinkUrlMaxLength,
            ));
        }
        if matches!(
            protocol,
            Protocol::Smtps
                | Protocol::Imaps
                | Protocol::Smtp
                | Protocol::Imap
                | Protocol::Ssh
                | Protocol::Postgres
        ) && (url.query().is_some() || !matches!(url.path(), "" | "/"))
        {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        Ok(Self {
            url,
            protocol,
            host,
            port,
            origin,
        })
    }
    pub fn origin(&self) -> &Origin {
        &self.origin
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    /// Whether it is given by an address, and one that no stranger may name (§17.3). What a name
    /// stands for is known only when it is resolved, before each connection.
    pub fn is_internal_address(&self) -> bool {
        self.host
            .parse()
            .is_ok_and(|address| !is_public_address(address))
    }
    /// Whether whoever holds the domain of one name can have a certificate for the other: both are, or
    /// are below, the same domain that somebody can register. Below the few public suffixes of two
    /// labels that are known here a name counts with its third. Under any other, as with a hosting
    /// service that gives out names below its own, two strangers count as one.
    pub fn shares_domain(&self, other: &Self) -> bool {
        const SECOND_LEVEL: [&str; 10] = [
            "ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org",
        ];
        fn domain(host: &str) -> &str {
            if host.parse::<std::net::Ipv4Addr>().is_ok() || host.contains(':') {
                return host;
            }
            let mut labels = host.rsplit('.');
            let country = labels.next().is_some_and(|label| label.len() == 2);
            let public = country && labels.next().is_some_and(|l| SECOND_LEVEL.contains(&l));
            let dots = host.rmatch_indices('.').nth(if public { 2 } else { 1 });
            dots.map_or(host, |(dot, _)| &host[dot + 1..])
        }
        domain(&self.host) == domain(&other.host)
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }
    pub fn url(&self) -> &str {
        self.url.as_str()
    }
    pub(crate) fn authority(&self) -> &str {
        self.origin
            .0
            .split_once("://")
            .map_or("", |(_, value)| value)
    }
}

/// An operator-authored exception names the origin *and* its permitted internal IPs.
/// Registrant input must never populate this configuration. The grant is returned
/// on every connection/response so the caller can name it in its registration and ledger.
#[derive(Clone, Debug)]
pub struct InternalDestination {
    pub origin: Origin,
    pub addresses: BTreeSet<IpAddr>,
}

#[derive(Clone, Debug)]
pub struct NetworkPolicy {
    pub allowed_ports: BTreeSet<(Protocol, u16)>,
    pub internal_destinations: Vec<InternalDestination>,
    /// Empty means all otherwise-valid origins. Deny always wins.
    pub allowed_origins: BTreeSet<Origin>,
    pub denied_origins: BTreeSet<Origin>,
}
impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allowed_ports: [(Protocol::Https, 443), (Protocol::Wss, 443)].into(),
            internal_destinations: Vec::new(),
            allowed_origins: BTreeSet::new(),
            denied_origins: BTreeSet::new(),
        }
    }
}
impl NetworkPolicy {
    pub fn check_origin(&self, destination: &Destination) -> Result<()> {
        if !self
            .allowed_ports
            .contains(&(destination.protocol, destination.port))
        {
            return Err(Error::new(ErrorKind::PortDenied));
        }
        if self.denied_origins.contains(&destination.origin)
            || !self.allowed_origins.is_empty()
                && !self.allowed_origins.contains(&destination.origin)
        {
            return Err(Error::new(ErrorKind::OriginDenied));
        }
        Ok(())
    }
    /// Every answer must pass before any connection. Connect failures may advance
    /// through this validated set within the same pre-send connection budget.
    pub fn validate(
        &self,
        destination: Destination,
        addresses: &[IpAddr],
    ) -> Result<ValidatedDestination> {
        self.check_origin(&destination)?;
        if addresses.is_empty() || addresses.len() > 256 {
            return Err(Error::new(ErrorKind::Dns));
        }
        let exception = self
            .internal_destinations
            .iter()
            .find(|entry| entry.origin == destination.origin);
        let mut used_exception = false;
        for address in addresses {
            if !is_public_address(*address) {
                if !exception.is_some_and(|entry| entry.addresses.contains(address)) {
                    return Err(Error::new(ErrorKind::AddressDenied));
                }
                used_exception = true;
            }
        }
        let addresses = addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, destination.port))
            .collect();
        let internal_exception = used_exception.then(|| destination.origin.clone());
        Ok(ValidatedDestination {
            destination,
            addresses,
            internal_exception,
        })
    }
}

/// Informational validation result. Connectors resolve and validate afresh themselves;
/// callers cannot reuse this as an indefinitely valid connection authorization.
#[derive(Debug)]
pub struct ValidatedDestination {
    pub(crate) destination: Destination,
    pub(crate) addresses: Vec<SocketAddr>,
    pub(crate) internal_exception: Option<Origin>,
}
impl ValidatedDestination {
    pub fn destination(&self) -> &Destination {
        &self.destination
    }
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
    pub fn internal_exception(&self) -> Option<&Origin> {
        self.internal_exception.as_ref()
    }
}

fn embedded_v4(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.to_ipv4_mapped().is_some()
        || s[..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0
        || s[..6] == [0, 0, 0, 0, 0, 0] && !ip.is_loopback() && !ip.is_unspecified()
        || s[0] == 0x64 && s[1] == 0xff9b
        || s[0] == 0x2002
        || s[0] == 0x2001 && s[1] == 0
        || s[4] & 0xfdff == 0 && s[5] == 0x5efe
}

/// Conservative public-unicast classification, including documentation, benchmarking,
/// shared, transition, reserved and cloud metadata ranges. All exceptions require an
/// operator origin/IP grant, never merely a registrant-selected hostname.
pub fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => {
            let s = ip.segments();
            (s[0] & 0xe000) == 0x2000
                && !embedded_v4(ip)
                && !(s[0] == 0x2001 && s[1] < 0x200)
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
                && !(s[0] == 0x3fff && s[1] < 0x1000)
                && s[..3] != [0x2620, 0x4f, 0x8000]
        }
    }
}
fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(matches!(a, 0 | 10 | 127 | 224..=255)
        || a == 100 && (64..=127).contains(&b)
        || a == 169 && b == 254
        || a == 172 && (16..=31).contains(&b)
        || a == 192
            && (b == 0 && matches!(c, 0 | 2)
                || b == 168
                || b == 88 && c == 99
                || b == 31 && c == 196
                || b == 52 && c == 193
                || b == 175 && c == 48)
        || a == 198 && (matches!(b, 18 | 19) || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113
        || ip == Ipv4Addr::new(168, 63, 129, 16))
}
