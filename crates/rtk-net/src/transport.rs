use crate::{
    Destination, Dns, NetworkPolicy, Origin, Protocol, ValidatedDestination,
    error::{Error, ErrorKind, Result},
    tls::ClientTls,
};
use rtk_types::{DurationMs, Param, defaults};
use std::{
    future::Future,
    io,
    net::SocketAddr,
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
    net::TcpStream,
    time::{Instant, Sleep, timeout_at},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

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
}
impl Network {
    pub fn new(policy: NetworkPolicy, dns: Arc<dyn Dns>, tls: ClientTls) -> Self {
        Self { policy, dns, tls }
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
        let validated = self.resolve(destination, connect_deadline).await?;
        let name = rustls::pki_types::ServerName::try_from(validated.destination.host().to_owned())
            .map_err(|_| Error::new(ErrorKind::InvalidDestination))?;
        let connector = TlsConnector::from(self.tls.config.clone());
        let (stream, peer) = timeout_at(connect_deadline, async {
            let address_count = validated.addresses.len();
            for (index, address) in validated.addresses.iter().enumerate() {
                let now = Instant::now();
                let remaining = connect_deadline.saturating_duration_since(now);
                let addresses_left = (address_count - index) as u32;
                let attempt_deadline = now
                    .checked_add(remaining.checked_div(addresses_left).unwrap_or_default())
                    .unwrap_or(connect_deadline)
                    .min(connect_deadline);
                let attempt = async {
                    let tcp = TcpStream::connect(address)
                        .await
                        .map_err(|_| ErrorKind::Connect)?;
                    tcp.set_nodelay(true).map_err(|_| ErrorKind::Connect)?;
                    if validated.destination.protocol() == Protocol::Ssh {
                        return Ok(Transport::Ssh(tcp));
                    }
                    let mut tcp = tcp;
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
                    connector
                        .connect(name.clone(), tcp)
                        .await
                        .map(|stream| Transport::Tls(Box::new(stream)))
                        .map_err(|_| ErrorKind::Tls)
                };
                match timeout_at(attempt_deadline, attempt).await {
                    Ok(Ok(stream)) => return Ok((stream, *address)),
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
            request_parameter: Param::EgressEventMaxSize,
            failed: None,
        })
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

    /// Implicit TLS SMTP. Explicitly allow port 465 (or the operator's alternate).
    /// Pass this stream to lettre inside the custodian; AUTH secrets never belong here.
    pub async fn connect_smtp(
        &self,
        destination: Destination,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<Connection> {
        self.connect_protocol(destination, Protocol::Smtps, limits, progress)
            .await
    }

    /// Implicit TLS IMAP. Explicitly allow port 993. The caller owns IMAP/IDLE
    /// parsing and calls `begin_operation` to start each bounded command/IDLE wait.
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
        if destination.protocol() != protocol {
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
    request_parameter: Param,
    failed: Option<ErrorKind>,
}
impl Connection {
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
