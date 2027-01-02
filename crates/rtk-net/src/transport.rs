use crate::{
    Destination, Dns, NetworkPolicy, Origin, Protocol, ValidatedDestination,
    error::{Error, ErrorKind, Result},
    tls::ClientTls,
};
use rtk_types::{DurationMs, OperationalDefaults, Param, defaults};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpSocket, TcpStream},
    time::{Instant, Sleep, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

// The Windows programs supply the IPC adapter. Keep DNS, pinning, deadlines
// and TLS here, including when connecting to an installed broker on this host.
#[cfg(windows)]
type LocalConnect = fn(SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;
#[cfg(windows)]
static LOCAL_CONNECT: std::sync::OnceLock<LocalConnect> = std::sync::OnceLock::new();

#[cfg(windows)]
pub fn install_loopback_connector(connect: LocalConnect) {
    let _ = LOCAL_CONNECT.set(connect);
}

/// One attempt's application-write progress. Keep a clone when cancelling a request:
/// dropping a future does not undo an effect. Never reuse it for another attempt.
#[derive(Clone, Default, Debug)]
pub struct SendProgress(Arc<ProgressState>);
#[derive(Default, Debug)]
struct ProgressState {
    written: AtomicBool,
    response_status: AtomicU16,
}
impl SendProgress {
    pub fn first_byte_written(&self) -> bool {
        self.0.written.load(Ordering::Acquire)
    }
    /// A received HTTP status survives cancellation while reading the body.
    pub fn response_status(&self) -> Option<u16> {
        match self.0.response_status.load(Ordering::Acquire) {
            0 => None,
            status => Some(status),
        }
    }
    pub(crate) fn received(&self, status: u16) {
        self.0.response_status.store(status, Ordering::Release);
    }
    fn written(&self, count: usize) {
        if count != 0 {
            self.0.written.store(true, Ordering::Release);
        }
    }
    pub(crate) fn mark_application_write(&self) {
        self.written(1);
    }
}

/// Finite per-operation time and body limits. Headers have a separate 16 KiB cap.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub absolute: DurationMs,
    pub connect_tls: DurationMs,
    pub request_bytes: usize,
    /// Registry parameter for the request cap, independent of its configured value.
    pub request_parameter: Param,
    pub response_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            absolute: DurationMs::from_secs(10),
            connect_tls: DurationMs::from_secs(10),
            request_bytes: defaults::EGRESS_EVENT_MAX_SIZE as usize,
            request_parameter: Param::EgressEventMaxSize,
            response_bytes: defaults::RESPONSE_BODY_READ_MAX as usize,
        }
    }
}
impl Limits {
    /// Broker SSE (§5) gets five minutes per stream, including setup. Preserve
    /// the ordinary connection budget and body caps. Apply before dialing so
    /// the socket and HTTP driver share the same non-renewable deadline.
    pub fn event_stream(self) -> Self {
        Self {
            absolute: DurationMs::from_secs(300),
            connect_tls: self.connect_tls.min(self.absolute),
            ..self
        }
    }

    /// PRD §25 C1: apply deployment time and size choices at the connection boundary.
    pub fn webhook_with_defaults(settings: &OperationalDefaults) -> Result<Self> {
        settings.validate().map_err(|outcome| match outcome {
            rtk_types::Outcome::BoundViolated { parameter } => {
                Error::bound(ErrorKind::InvalidRequest, parameter)
            }
            _ => Error::new(ErrorKind::InvalidRequest),
        })?;
        let limits = Self {
            absolute: settings.webhook_attempt_deadline,
            connect_tls: settings.webhook_connect_deadline,
            request_bytes: usize::try_from(settings.egress_event_max_size)
                .map_err(|_| Error::bound(ErrorKind::InvalidRequest, Param::EgressEventMaxSize))?,
            request_parameter: Param::EgressEventMaxSize,
            response_bytes: usize::try_from(settings.response_body_read_max)
                .map_err(|_| Error::bound(ErrorKind::InvalidRequest, Param::ResponseBodyReadMax))?,
        };
        limits.deadlines()?;
        Ok(limits)
    }
    /// The ping cap is independent of the egress-event cap (PRD §25 C1).
    pub fn ping_with_defaults(settings: &OperationalDefaults) -> Result<Self> {
        let limits = Self {
            request_bytes: usize::try_from(settings.ping_max_size)
                .map_err(|_| Error::bound(ErrorKind::InvalidRequest, Param::PingMaxSize))?,
            request_parameter: Param::PingMaxSize,
            ..Self::webhook_with_defaults(settings)?
        };
        limits.deadlines()?;
        Ok(limits)
    }
    pub fn webhook() -> Self {
        Self {
            absolute: defaults::WEBHOOK_ATTEMPT_DEADLINE,
            connect_tls: defaults::WEBHOOK_CONNECT_DEADLINE,
            ..Self::default()
        }
    }
    pub fn ping() -> Self {
        Self {
            request_bytes: defaults::PING_MAX_SIZE as usize,
            request_parameter: Param::PingMaxSize,
            ..Self::webhook()
        }
    }
    pub(crate) fn deadlines(self) -> Result<(Instant, Instant)> {
        if self.absolute == DurationMs::ZERO
            || self.connect_tls == DurationMs::ZERO
            || self.request_bytes == 0
            || self.response_bytes == 0
        {
            return Err(Error::new(ErrorKind::InvalidRequest));
        }
        let now = Instant::now();
        let absolute = now
            .checked_add(Duration::from_millis(self.absolute.as_millis()))
            .ok_or_else(|| Error::new(ErrorKind::InvalidRequest))?;
        let connect = now
            .checked_add(Duration::from_millis(self.connect_tls.as_millis()))
            .ok_or_else(|| Error::new(ErrorKind::InvalidRequest))?;
        Ok((absolute, connect.min(absolute)))
    }
}

/// Immutable operator policy, DNS and TLS profile shared by all protocol adapters.
#[derive(Clone)]
pub struct Network {
    pub(crate) policy: NetworkPolicy,
    pub(crate) dns: Arc<dyn Dns>,
    pub(crate) tls: ClientTls,
    source_address: Option<IpAddr>,
}
impl Network {
    /// Assemble installer/operator-pinned HTTPS readers (PRD §7.6, §7.8, §19).
    /// Private addresses remain exact origin/IP grants, never a global network exception.
    pub fn https(
        endpoints: &[String],
        ca: &[Vec<u8>],
        internal: &[(String, Vec<IpAddr>)],
        clock: Arc<dyn rtk_env::Clock>,
    ) -> Result<Self> {
        if ca.len() > 8
            || internal.len() > 128
            || internal.iter().any(|(_, addresses)| addresses.len() > 16)
        {
            return Err(Error::new(ErrorKind::InvalidRequest));
        }
        let mut policy = NetworkPolicy::default();
        for endpoint in endpoints {
            let destination = Destination::parse(endpoint)?;
            if destination.protocol() != Protocol::Https {
                return Err(Error::new(ErrorKind::OriginDenied));
            }
            policy
                .allowed_ports
                .insert((Protocol::Https, destination.port()));
        }
        for (origin, addresses) in internal {
            policy
                .internal_destinations
                .push(crate::InternalDestination {
                    origin: Origin::parse(origin)?,
                    addresses: addresses.iter().copied().collect(),
                });
        }
        let roots = if ca.is_empty() {
            crate::tls::TrustRoots::Public
        } else {
            crate::tls::TrustRoots::Private(ca.iter().cloned().map(Into::into).collect())
        };
        Ok(Self::new(
            policy,
            Arc::new(crate::SystemDns::new()?),
            ClientTls::new(roots, None, None, clock)?,
        ))
    }

    pub fn new(policy: NetworkPolicy, dns: Arc<dyn Dns>, tls: ClientTls) -> Self {
        Self {
            policy,
            dns,
            tls,
            source_address: None,
        }
    }

    /// Apply operator policy to an HTTPS emitter (§17.3). This narrows the
    /// existing network. A listed origin never grants a private address.
    pub fn with_sink_policy(
        mut self,
        allowed: &[String],
        denied: &[String],
        source: Option<IpAddr>,
    ) -> Result<Self> {
        if allowed.len() > 1024 || denied.len() > 1024 || !self.policy.allowed_origins.is_empty() {
            return Err(Error::new(ErrorKind::InvalidRequest));
        }
        for (names, set) in [
            (allowed, &mut self.policy.allowed_origins),
            (denied, &mut self.policy.denied_origins),
        ] {
            for name in names {
                if Destination::parse(name)?.protocol() != Protocol::Https {
                    return Err(Error::new(ErrorKind::OriginDenied));
                }
                set.insert(Origin::parse(name)?);
            }
        }
        match source {
            Some(address) => self.with_source_address(address),
            None => Ok(self),
        }
    }

    /// Select the operator's identified local egress address (NP-7) for every
    /// outbound protocol. The OS chooses the ephemeral port. A bind failure or
    /// address-family mismatch fails closed; there is no default-route fallback.
    /// NAT/public-address identification remains the deployment owner's obligation.
    pub fn with_source_address(mut self, address: IpAddr) -> Result<Self> {
        if address.is_unspecified()
            || address.is_multicast()
            || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Error::new(ErrorKind::InvalidRequest));
        }
        self.source_address = Some(address);
        Ok(self)
    }

    async fn connect_tcp(&self, address: SocketAddr) -> std::result::Result<TcpStream, ErrorKind> {
        #[cfg(windows)]
        if address.ip().is_loopback() && rtk_crypto::private_fs::in_container() {
            // Never silently lose a caller's source-address constraint.
            if self.source_address.is_some() {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Connect,
                    "a service loopback pipe cannot pin the source address",
                    port = address.port()
                );
                return Err(ErrorKind::Connect);
            }
            let connect = LOCAL_CONNECT.get().ok_or(ErrorKind::Connect)?;
            return connect(address).await.map_err(|_| {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Connect,
                    "local destination unavailable through the service pipe"
                );
                ErrorKind::Connect
            });
        }
        match self.source_address {
            Some(source) => {
                if source.is_ipv4() != address.is_ipv4() {
                    return Err(ErrorKind::Connect);
                }
                let socket = if source.is_ipv4() {
                    TcpSocket::new_v4()
                } else {
                    TcpSocket::new_v6()
                }
                .map_err(|_| ErrorKind::Connect)?;
                socket
                    .bind(SocketAddr::new(source, 0))
                    .map_err(|_| ErrorKind::Connect)?;
                socket
                    .connect(address)
                    .await
                    .map_err(|_| ErrorKind::Connect)
            }
            None => TcpStream::connect(address)
                .await
                .map_err(|_| ErrorKind::Connect),
        }
    }

    /// Registration/preflight check. A later send re-resolves and revalidates.
    pub async fn validate(
        &self,
        destination: Destination,
        limits: Limits,
    ) -> Result<ValidatedDestination> {
        let (_, deadline) = limits.deadlines()?;
        self.resolve(destination, deadline).await
    }

    pub(crate) async fn resolve(
        &self,
        destination: Destination,
        deadline: Instant,
    ) -> Result<ValidatedDestination> {
        self.policy.check_origin(&destination)?;
        let addresses = if let Ok(ip) = destination.host().parse() {
            vec![ip]
        } else {
            timeout_at(deadline, self.dns.resolve(destination.host()))
                .await
                .map_err(|_| Error::new(ErrorKind::Deadline))??
        };
        if Instant::now() >= deadline {
            return Err(Error::new(ErrorKind::Deadline));
        }
        self.policy.validate(destination, &addresses)
    }

    pub(crate) async fn connect(
        &self,
        destination: Destination,
        deadline: Instant,
        connect_deadline: Instant,
        progress: SendProgress,
    ) -> Result<Connection> {
        use rtk_env::log::{self, Span, Step};
        let span = Span::begin(
            Step::Network,
            Some(connect_deadline.saturating_duration_since(Instant::now())),
        );
        let result: Result<Connection> = async {
            let validated = self.resolve(destination, connect_deadline).await?;
            let name =
                rustls::pki_types::ServerName::try_from(validated.destination.host().to_owned())
                    .map_err(|_| Error::new(ErrorKind::InvalidDestination))?;
            let connector = TlsConnector::from(self.tls.config.clone());
            let (stream, peer, read_prefix) = timeout_at(connect_deadline, async {
                let address_count = validated.addresses.len();
                for (index, address) in validated.addresses.iter().enumerate() {
                    if index > 0 {
                        log::retry(
                            Step::Connect,
                            index as u64,
                            &rtk_types::Outcome::TargetUnavailable,
                        );
                    }
                    let now = Instant::now();
                    let remaining = connect_deadline.saturating_duration_since(now);
                    let addresses_left = (address_count - index) as u32;
                    let attempt_deadline = now
                        .checked_add(remaining.checked_div(addresses_left).unwrap_or_default())
                        .unwrap_or(connect_deadline)
                        .min(connect_deadline);
                    let attempt = async {
                        let mut tcp = self.connect_tcp(*address).await?;
                        tcp.set_nodelay(true).map_err(|_| ErrorKind::Connect)?;
                        if validated.destination.protocol() == Protocol::Ssh {
                            return Ok((Transport::Ssh(tcp), None));
                        }
                        if validated.destination.protocol() == Protocol::Postgres {
                            // SSLRequest is transport negotiation, never an authentication value.
                            // Refusing TLS never permits a cleartext startup or password fallback.
                            tcp.write_all(&[0, 0, 0, 8, 4, 210, 22, 47])
                                .await
                                .map_err(|_| ErrorKind::Tls)?;
                            let mut answer = [0u8];
                            tcp.read_exact(&mut answer)
                                .await
                                .map_err(|_| ErrorKind::Tls)?;
                            if answer != *b"S" {
                                return Err(ErrorKind::Tls);
                            }
                        }
                        let read_prefix =
                            crate::starttls::negotiate(&mut tcp, validated.destination.protocol())
                                .await?;
                        let stream = connector
                            .connect(name.clone(), tcp)
                            .await
                            .map_err(|_| ErrorKind::Tls)?;
                        Ok((Transport::Tls(Box::new(stream)), read_prefix))
                    };
                    match timeout_at(attempt_deadline, attempt).await {
                        Ok(Ok((stream, read_prefix))) => {
                            return Ok((stream, *address, read_prefix));
                        }
                        Ok(Err(ErrorKind::Tls)) => return Err(Error::new(ErrorKind::Tls)),
                        Ok(Err(_)) => continue,
                        Err(_) if index + 1 == address_count => {
                            return Err(Error::new(ErrorKind::Deadline));
                        }
                        Err(_) => {}
                    }
                }
                Err(Error::new(ErrorKind::Connect))
            })
            .await
            .map_err(|_| Error::new(ErrorKind::Deadline))??;
            Ok(Connection {
                stream,
                origin: validated.destination.origin().clone(),
                progress,
                deadline: Box::pin(tokio::time::sleep_until(deadline)),
                peer,
                internal_exception: validated.internal_exception,
                read_remaining: None,
                write_remaining: None,
                read_prefix: read_prefix.unwrap_or_default(),
                request_parameter: Param::EgressEventMaxSize,
                failed: None,
            })
        }
        .await;
        if let Err(error) = &result {
            let rule = match error.kind {
                ErrorKind::PortDenied => Step::Port,
                ErrorKind::OriginDenied => Step::Origin,
                ErrorKind::AddressDenied => Step::Address,
                ErrorKind::Dns => Step::Dns,
                ErrorKind::Tls => Step::Tls,
                ErrorKind::Deadline => Step::Deadline,
                ErrorKind::Connect => Step::Connect,
                _ => Step::Network,
            };
            log::note!(
                Refused,
                rule,
                "outbound connection did not pass the network checks",
                outcome = rtk_types::HasOutcome::outcome(error),
                first_byte_written = error.first_byte_written
            );
        }
        span.result(result)
    }

    /// Connect native SSH through the same fresh DNS validation and IP/port allowlist.
    /// Only the SSH adapter may send authentication, after its pinned-host-key check.
    pub async fn connect_ssh(
        &self,
        destination: Destination,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<Connection> {
        self.connect_protocol(destination, Protocol::Ssh, limits, progress)
            .await
    }

    /// PostgreSQL with a mandatory SSLRequest upgrade and the configured TLS 1.3 roots and pins.
    /// The returned stream is encrypted; cleartext and MD5 authentication remain refused by
    /// the custodian's SASL adapter.
    pub async fn connect_postgres(
        &self,
        destination: Destination,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<Connection> {
        self.connect_protocol(destination, Protocol::Postgres, limits, progress)
            .await
    }

    /// SMTP over implicit TLS (`smtps`, port 465) or mandatory STARTTLS (`smtp`,
    /// default port 25, or explicit submission port 587); ports require operator grants.
    /// STARTTLS consumes the cleartext negotiation and replays the original SMTP greeting on
    /// the returned TLS stream. The custodian reads this original `220` response and must
    /// issue a fresh EHLO inside TLS before AUTH.
    /// AUTH secrets and mail delivery belong to the custodian, never to negotiation.
    pub async fn connect_smtp(
        &self,
        destination: Destination,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<Connection> {
        self.connect_protocol(destination, Protocol::Smtps, limits, progress)
            .await
    }

    /// IMAP over implicit TLS (`imaps`, port 993) or mandatory STARTTLS (`imap`,
    /// port 143); ports still require operator grants. STARTTLS consumes the greeting
    /// and upgrade response. The caller must query capabilities anew inside TLS and
    /// use `begin_operation` for each bounded command/IDLE wait.
    pub async fn connect_imap(
        &self,
        destination: Destination,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<Connection> {
        self.connect_protocol(destination, Protocol::Imaps, limits, progress)
            .await
    }

    async fn connect_protocol(
        &self,
        destination: Destination,
        protocol: Protocol,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<Connection> {
        if destination.protocol() != protocol
            && !matches!(
                (protocol, destination.protocol()),
                (Protocol::Smtps, Protocol::Smtp) | (Protocol::Imaps, Protocol::Imap)
            )
        {
            return Err(Error::new(ErrorKind::InvalidDestination));
        }
        let (absolute, connect) = limits.deadlines()?;
        let mut connection = self
            .connect(destination, absolute, connect, progress)
            .await?;
        connection.read_remaining = Some(limits.response_bytes);
        connection.write_remaining = Some(limits.request_bytes);
        connection.request_parameter = limits.request_parameter;
        Ok(connection)
    }
}

// Protocol encryption belongs to rustls (TLS) or to the SSH adapter (SSH). The socket
// itself never escapes, so deadlines, byte caps and send-progress tracking remain common.
enum Transport {
    Tls(Box<TlsStream<TcpStream>>),
    Ssh(TcpStream),
}
impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
            Self::Ssh(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tls(s) => Pin::new(s).poll_write(cx, bytes),
            Self::Ssh(s) => Pin::new(s).poll_write(cx, bytes),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
            Self::Ssh(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
            Self::Ssh(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tls(s) => s.is_write_vectored(),
            Self::Ssh(s) => s.is_write_vectored(),
        }
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tls(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Ssh(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }
}

/// An established, pinned protocol connection with application-write tracking. No raw
/// socket extraction or TLS bypass is exposed. Any I/O error poisons the stream.
pub struct Connection {
    stream: Transport,
    progress: SendProgress,
    pub(crate) deadline: Pin<Box<Sleep>>,
    pub(crate) origin: Origin,
    peer: SocketAddr,
    internal_exception: Option<Origin>,
    pub(crate) read_remaining: Option<usize>,
    write_remaining: Option<usize>,
    read_prefix: Vec<u8>,
    request_parameter: Param,
    failed: Option<ErrorKind>,
}
impl Connection {
    /// The selected local interface address, for operator egress diagnostics.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        let tcp = match &self.stream {
            Transport::Tls(stream) => stream.get_ref().0,
            Transport::Ssh(stream) => stream,
        };
        tcp.local_addr()
            .map_err(|_| Error::new(ErrorKind::Transport).with_progress(self.first_byte_written()))
    }

    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.stream {
            Transport::Tls(stream) => stream.get_ref().1.alpn_protocol(),
            Transport::Ssh(_) => None,
        }
    }

    /// Expiry of the authenticated leaf on this connection, including resumed TLS sessions.
    pub fn peer_certificate_expiry(&self) -> Result<rtk_types::Timestamp> {
        let Transport::Tls(stream) = &self.stream else {
            return Err(Error::new(ErrorKind::CapabilityAbsent));
        };
        let leaf = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| Error::new(ErrorKind::Tls))?;
        crate::tls::certificate_expiry(leaf.as_ref())
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
    pub fn internal_exception(&self) -> Option<&Origin> {
        self.internal_exception.as_ref()
    }
    pub fn first_byte_written(&self) -> bool {
        self.progress.first_byte_written()
    }
    pub fn progress(&self) -> SendProgress {
        self.progress.clone()
    }
    /// Native session proof-of-possession channel binding (§4.9).
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<()> {
        let Transport::Tls(stream) = &self.stream else {
            return Err(Error::new(ErrorKind::CapabilityAbsent));
        };
        stream
            .get_ref()
            .1
            .export_keying_material(output, label, context)
            .map(|_| ())
            .map_err(|_| Error::new(ErrorKind::Tls))
    }
    pub fn error(&self) -> Error {
        let kind = self.failed.unwrap_or(ErrorKind::Transport);
        let error = if kind == ErrorKind::RequestTooLarge {
            Error::bound(kind, self.request_parameter)
        } else {
            Error::new(kind)
        };
        error.with_progress(self.first_byte_written())
    }
    /// Starts another bounded protocol operation on a healthy mail/WS connection.
    /// It cannot resurrect a stream that timed out or failed mid-command.
    pub fn begin_operation(&mut self, limits: Limits, progress: SendProgress) -> Result<()> {
        if self.failed.is_some() {
            return Err(self.error());
        }
        let (absolute, _) = limits.deadlines()?;
        self.deadline.as_mut().reset(absolute);
        self.read_remaining = Some(limits.response_bytes);
        self.write_remaining = Some(limits.request_bytes);
        self.request_parameter = limits.request_parameter;
        self.progress = progress;
        Ok(())
    }
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.failed.is_none() && self.deadline.as_mut().poll(cx).is_ready() {
            self.failed = Some(ErrorKind::Deadline);
        }
        match self.failed {
            Some(_) => Err(io::Error::other(self.error())),
            None => Ok(()),
        }
    }
    fn fail(&mut self, kind: ErrorKind) -> io::Error {
        self.failed = Some(kind);
        io::Error::other(self.error())
    }
}
impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(cx)?;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.read_prefix.is_empty() {
            let max = this
                .read_remaining
                .unwrap_or(buf.remaining())
                .min(buf.remaining());
            if max == 0 {
                return Poll::Ready(Err(this.fail(ErrorKind::ResponseTooLarge)));
            }
            let n = max.min(this.read_prefix.len());
            buf.put_slice(&this.read_prefix[..n]);
            this.read_prefix.drain(..n);
            if let Some(left) = &mut this.read_remaining {
                *left -= n;
            }
            return Poll::Ready(Ok(()));
        }
        if this.read_remaining == Some(0) {
            // A body exactly at the cap may end here. Probe one byte to distinguish
            // EOF from overflow without returning or retaining any excess content.
            let mut byte = [0];
            let mut probe = ReadBuf::new(&mut byte);
            return match Pin::new(&mut this.stream).poll_read(cx, &mut probe) {
                Poll::Ready(Ok(())) if probe.filled().is_empty() => Poll::Ready(Ok(())),
                Poll::Ready(Ok(())) => Poll::Ready(Err(this.fail(ErrorKind::ResponseTooLarge))),
                Poll::Ready(Err(_)) => Poll::Ready(Err(this.fail(ErrorKind::Transport))),
                Poll::Pending => Poll::Pending,
            };
        }
        let max = this
            .read_remaining
            .unwrap_or(buf.remaining())
            .min(buf.remaining());
        let mut limited = ReadBuf::new(buf.initialize_unfilled_to(max));
        match Pin::new(&mut this.stream).poll_read(cx, &mut limited) {
            Poll::Ready(Ok(())) => {
                let n = limited.filled().len();
                buf.advance(n);
                if let Some(left) = &mut this.read_remaining {
                    *left -= n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(this.fail(ErrorKind::Transport))),
            Poll::Pending => Poll::Pending,
        }
    }
}
impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check(cx)?;
        if this.write_remaining.is_some_and(|n| buf.len() > n) {
            return Poll::Ready(Err(this.fail(ErrorKind::RequestTooLarge)));
        }
        match Pin::new(&mut this.stream).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.progress.written(n);
                if let Some(left) = &mut this.write_remaining {
                    *left -= n;
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(this.fail(ErrorKind::Transport))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(cx)?;
        match Pin::new(&mut this.stream).poll_flush(cx) {
            Poll::Ready(Err(_)) => Poll::Ready(Err(this.fail(ErrorKind::Transport))),
            other => other,
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(cx)?;
        match Pin::new(&mut this.stream).poll_shutdown(cx) {
            Poll::Ready(Err(_)) => Poll::Ready(Err(this.fail(ErrorKind::Transport))),
            other => other,
        }
    }
}

pub(crate) fn request_size_error(limits: Limits) -> Error {
    Error::bound(ErrorKind::RequestTooLarge, limits.request_parameter)
}
