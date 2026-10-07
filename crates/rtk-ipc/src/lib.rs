//! Authenticated local IPC infrastructure for Ratatoskr.
//!
//! This crate implements the local part of PRD §4.9 and §17.5: bounded, byte-oriented
//! length-prefixed framing; authenticated Unix-domain socket connections; OS peer credentials;
//! per-client revocable tokens; fail-closed required-peer state; secure socket paths; and the
//! opt-in loopback HTTP authentication checks. The RCE payload itself belongs to `rtk-codec`;
//! this crate deliberately transports opaque bytes so framing can be used before that codec is
//! available.
//!
//! The normal Unix flow is [`UnixIpcListener::bind`] on the server and
//! [`connect_unix`] on the client. A client first sends a fixed-size authentication frame. The
//! listener checks the kernel-reported peer credentials and the client's token before returning
//! an [`AuthenticatedUnixStream`] for application frames.
#![forbid(unsafe_code)]

use rand_core::CryptoRngCore;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use rtk_types::{HasOutcome, Outcome};

use std::collections::HashMap;
use std::fmt;
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};

/// The default maximum size of one IPC payload, in bytes.
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

/// The number of random bytes in every client token.
pub const CLIENT_TOKEN_BYTES: usize = 32;

const FRAME_PREFIX_BYTES: usize = std::mem::size_of::<u32>();
#[cfg(unix)]
const AUTH_MAGIC: &[u8; 8] = b"RTKIPC\0\x01";
#[cfg(unix)]
const AUTH_OK: &[u8] = b"RTKIPC-OK";
#[cfg(unix)]
const AUTH_REJECT: &[u8] = b"RTKIPC-REJECT";
#[cfg(unix)]
const AUTH_FRAME_BYTES: usize = AUTH_MAGIC.len() + std::mem::size_of::<u64>() + CLIENT_TOKEN_BYTES;

/// Errors returned by the IPC layer.
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    /// The operating system reported an I/O error.
    #[error("ipc I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The operating system could not provide peer credentials.
    #[cfg(unix)]
    #[error("peer credentials: {0}")]
    PeerCredentials(#[source] nix::Error),
    /// This platform has no implemented IPC credential or transport construction.
    #[error("capability-absent")]
    CapabilityAbsent,
    /// A peer UID did not match the guard's expected UID.
    #[error("peer UID {actual} is not authorized for UID {expected}")]
    PeerUidMismatch { expected: u32, actual: u32 },
    /// A client token was absent, malformed, invalid, or revoked.
    #[error("client token rejected")]
    TokenRejected,
    /// The required process is not currently connected and operations fail closed.
    #[error("required peer is unavailable")]
    PeerRequired,
    /// A frame's advertised or actual size exceeds the configured limit.
    #[error("frame size {size} exceeds limit {limit}")]
    FrameTooLarge { size: usize, limit: usize },
    /// A frame limit cannot be represented by the four-byte wire prefix.
    #[error("invalid frame limit")]
    InvalidFrameLimit,
    /// A frame or authentication payload is not valid for this binding.
    #[error("malformed IPC frame")]
    MalformedFrame,
    /// The peer closed the stream before a complete frame arrived.
    #[error("unexpected end of IPC stream")]
    UnexpectedEof,
    /// A secure socket directory or socket path failed validation.
    #[error("insecure socket path")]
    InsecureSocketPath,
    /// The expected Host value was not a loopback address.
    #[error("invalid loopback Host")]
    InvalidLoopbackHost,
    /// The Host header was absent or did not match the configured loopback address.
    #[error("loopback Host rejected")]
    HostRejected,
    /// An Origin header was present but not allowlisted.
    #[error("loopback Origin rejected")]
    OriginRejected,
    /// The Authorization header was absent or did not contain a valid token.
    #[error("loopback Authorization rejected")]
    AuthorizationRejected,
    /// The token registry exhausted its non-secret token identifiers.
    #[error("client token registry exhausted")]
    TokenRegistryExhausted,
    /// The injected RNG could not mint a token.
    #[error("token randomness failed")]
    Randomness,
}

impl HasOutcome for IpcError {
    fn outcome(&self) -> Outcome {
        match self {
            IpcError::PeerUidMismatch { .. }
            | IpcError::TokenRejected
            | IpcError::HostRejected
            | IpcError::OriginRejected
            | IpcError::AuthorizationRejected => Outcome::PolicyDenied,
            IpcError::PeerRequired => Outcome::TargetUnavailable,
            IpcError::CapabilityAbsent => Outcome::CapabilityAbsent,
            IpcError::FrameTooLarge { .. }
            | IpcError::InvalidFrameLimit
            | IpcError::MalformedFrame
            | IpcError::UnexpectedEof
            | IpcError::InsecureSocketPath
            | IpcError::InvalidLoopbackHost => Outcome::Malformed,
            IpcError::Io(_) | IpcError::Randomness | IpcError::TokenRegistryExhausted => {
                Outcome::Failed
            }
            #[cfg(unix)]
            IpcError::PeerCredentials(_) => Outcome::Failed,
        }
    }
}

/// A bounded length-prefixed framing policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameLimits {
    max_frame_size: usize,
}

impl FrameLimits {
    /// Creates a policy with a positive maximum that fits in the four-byte wire prefix.
    pub const fn new(max_frame_size: usize) -> Result<Self, IpcError> {
        if max_frame_size == 0 || max_frame_size > u32::MAX as usize {
            Err(IpcError::InvalidFrameLimit)
        } else {
            Ok(Self { max_frame_size })
        }
    }

    /// The maximum payload size accepted by this policy.
    pub const fn max_frame_size(self) -> usize {
        self.max_frame_size
    }
}

impl Default for FrameLimits {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }
}

/// Reads one big-endian u32 length-prefixed payload without allocating above `limits`.
pub async fn read_frame<R>(reader: &mut R, limits: FrameLimits) -> Result<Vec<u8>, IpcError>
where
    R: AsyncRead + Unpin,
{
    let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(map_read_error)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size > limits.max_frame_size() {
        return Err(IpcError::FrameTooLarge {
            size,
            limit: limits.max_frame_size(),
        });
    }
    let mut payload = vec![0_u8; size];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(map_read_error)?;
    Ok(payload)
}

/// Writes one big-endian u32 length-prefixed payload after enforcing `limits`.
pub async fn write_frame<W>(
    writer: &mut W,
    payload: &[u8],
    limits: FrameLimits,
) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > limits.max_frame_size() {
        return Err(IpcError::FrameTooLarge {
            size: payload.len(),
            limit: limits.max_frame_size(),
        });
    }
    let size = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        size: payload.len(),
        limit: limits.max_frame_size(),
    })?;
    writer.write_all(&size.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    Ok(())
}

fn map_read_error(error: std::io::Error) -> IpcError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        IpcError::UnexpectedEof
    } else {
        IpcError::Io(error)
    }
}

/// A stable, non-secret identifier for one client token.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenId(u64);

impl TokenId {
    /// Returns the numeric identifier used by the local token registry.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TokenId").field(&self.0).finish()
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A token returned by [`TokenRegistry::mint`].
///
/// The token bytes are deliberately not `Debug`, `Display`, or serializable. Use
/// [`ClientToken::as_bytes`] only at the IPC boundary and [`ClientToken::authorization_header`]
/// when constructing a loopback HTTP request.
pub struct ClientToken {
    id: TokenId,
    secret: Zeroizing<[u8; CLIENT_TOKEN_BYTES]>,
}

impl Clone for ClientToken {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            secret: Zeroizing::new(*self.secret),
        }
    }
}

impl ClientToken {
    /// The non-secret registry identifier.
    pub const fn id(&self) -> TokenId {
        self.id
    }

    /// The token bytes for the authenticated local-socket handshake.
    pub fn as_bytes(&self) -> &[u8] {
        &self.secret[..]
    }

    /// Alias for [`ClientToken::as_bytes`] for callers naming credentials as bytes.
    pub fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    /// Returns an opaque encoded token value suitable for a `Bearer` authorization scheme.
    pub fn bearer_value(&self) -> BearerToken {
        BearerToken::new(encode_token(self.id, &self.secret))
    }

    /// Returns the complete `Authorization` header value (`Bearer <token>`).
    pub fn authorization_header(&self) -> BearerToken {
        let mut value = String::from("Bearer ");
        value.push_str(self.bearer_value().as_str());
        BearerToken::new(value)
    }

    /// Constant-time equality of the secret bytes, including the fixed length.
    pub fn secret_eq(&self, candidate: &[u8]) -> bool {
        constant_time_token_eq(&self.secret, candidate)
    }
}

/// An encoded bearer value containing a token ID and token secret.
///
/// This wrapper intentionally does not implement `Debug`, `Display`, or serialization. Callers
/// pass it to an HTTP client with [`BearerToken::as_str`], then let it drop.
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The header-safe string representation.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Consumes the wrapper and returns its string for an HTTP library that requires ownership.
    pub fn into_string(self) -> String {
        self.0.to_string()
    }
}

struct TokenRecord {
    secret: Zeroizing<[u8; CLIENT_TOKEN_BYTES]>,
}

struct TokenState {
    next_id: u64,
    records: HashMap<TokenId, TokenRecord>,
}

/// A thread-safe registry of distinct, revocable per-client tokens.
///
/// Token generation always consumes the caller-supplied [`CryptoRngCore`]; this type never reads
/// a clock or obtains randomness by itself.
#[derive(Clone)]
pub struct TokenRegistry {
    state: Arc<Mutex<TokenState>>,
}

impl Default for TokenRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(TokenState {
                next_id: 1,
                records: HashMap::new(),
            })),
        }
    }

    /// Mints one distinct token using the injected cryptographically secure RNG.
    pub fn mint(&self, rng: &mut dyn CryptoRngCore) -> Result<ClientToken, IpcError> {
        let mut secret = Zeroizing::new([0_u8; CLIENT_TOKEN_BYTES]);
        rng.try_fill_bytes(&mut *secret)
            .map_err(|_| IpcError::Randomness)?;

        let mut state = lock_unpoisoned(&self.state);
        let id = TokenId(state.next_id);
        state.next_id = state
            .next_id
            .checked_add(1)
            .ok_or(IpcError::TokenRegistryExhausted)?;
        state.records.insert(
            id,
            TokenRecord {
                secret: Zeroizing::new(*secret),
            },
        );
        Ok(ClientToken { id, secret })
    }

    /// Revokes a token. Revocation is idempotent and does not disclose whether an ID existed.
    pub fn revoke(&self, id: TokenId) {
        lock_unpoisoned(&self.state).records.remove(&id);
    }

    /// Returns whether a token ID is currently active.
    pub fn is_active(&self, id: TokenId) -> bool {
        lock_unpoisoned(&self.state).records.contains_key(&id)
    }

    /// Checks a token ID and raw token bytes in constant time.
    pub fn verify(&self, id: TokenId, candidate: &[u8]) -> Result<(), IpcError> {
        let state = lock_unpoisoned(&self.state);
        let valid = state
            .records
            .get(&id)
            .is_some_and(|record| constant_time_token_eq(&record.secret, candidate));
        if valid {
            Ok(())
        } else {
            Err(IpcError::TokenRejected)
        }
    }

    /// Checks an encoded token value of the form `<id>.<64 lowercase hex characters>`.
    pub fn verify_bearer(&self, value: &str) -> Result<(), IpcError> {
        let (id_text, secret_text) = value.split_once('.').ok_or(IpcError::TokenRejected)?;
        let id = id_text
            .parse::<u64>()
            .map(TokenId)
            .map_err(|_| IpcError::TokenRejected)?;
        let secret = decode_token_hex(secret_text).ok_or(IpcError::TokenRejected)?;
        self.verify(id, &secret)
    }

    /// Checks a complete `Authorization: Bearer ...` header value.
    pub fn verify_authorization(&self, header: &str) -> Result<(), IpcError> {
        let value = header
            .strip_prefix("Bearer ")
            .filter(|value| !value.is_empty())
            .ok_or(IpcError::TokenRejected)?;
        self.verify_bearer(value)
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn constant_time_token_eq(expected: &[u8; CLIENT_TOKEN_BYTES], candidate: &[u8]) -> bool {
    let mut padded = [0_u8; CLIENT_TOKEN_BYTES];
    let copied = candidate.len().min(CLIENT_TOKEN_BYTES);
    padded[..copied].copy_from_slice(&candidate[..copied]);
    let bytes_equal = expected.ct_eq(&padded);
    let length_equal = (candidate.len() as u64).ct_eq(&(CLIENT_TOKEN_BYTES as u64));
    bool::from(bytes_equal & length_equal)
}

fn encode_token(id: TokenId, secret: &[u8; CLIENT_TOKEN_BYTES]) -> String {
    let mut encoded = String::with_capacity(24 + CLIENT_TOKEN_BYTES * 2);
    encoded.push_str(&id.0.to_string());
    encoded.push('.');
    for byte in secret {
        encoded.push(hex_digit(byte >> 4));
        encoded.push(hex_digit(byte & 0x0f));
    }
    encoded
}

fn hex_digit(value: u8) -> char {
    if value < 10 {
        (b'0' + value) as char
    } else {
        (b'a' + value - 10) as char
    }
}

fn decode_token_hex(value: &str) -> Option<[u8; CLIENT_TOKEN_BYTES]> {
    if value.len() != CLIENT_TOKEN_BYTES * 2 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut decoded = [0_u8; CLIENT_TOKEN_BYTES];
    for (index, output) in decoded.iter_mut().enumerate() {
        let high = hex_value(*bytes.get(index * 2)?)?;
        let low = hex_value(*bytes.get(index * 2 + 1)?)?;
        *output = (high << 4) | low;
    }
    Some(decoded)
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

/// Credentials reported by the operating system for a connected Unix socket peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Effective user ID of the peer.
    pub uid: u32,
    /// Effective group ID of the peer.
    pub gid: u32,
    /// Peer process ID where the platform exposes it.
    pub pid: Option<u32>,
}

impl PeerCredentials {
    /// The effective user ID of the peer.
    pub const fn uid(self) -> u32 {
        self.uid
    }

    /// The effective group ID of the peer.
    pub const fn gid(self) -> u32 {
        self.gid
    }

    /// The peer process ID when the platform exposes one.
    pub const fn pid(self) -> Option<u32> {
        self.pid
    }
}

/// Retrieves peer credentials from a connected Unix stream using the platform's kernel API.
#[cfg(target_os = "linux")]
pub fn peer_credentials(stream: &tokio::net::UnixStream) -> Result<PeerCredentials, IpcError> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials as PeerCredentialsOpt};
    let credentials = getsockopt(stream, PeerCredentialsOpt).map_err(IpcError::PeerCredentials)?;
    let pid = u32::try_from(credentials.pid()).map_err(|_| IpcError::CapabilityAbsent)?;
    Ok(PeerCredentials {
        uid: credentials.uid(),
        gid: credentials.gid(),
        pid: Some(pid),
    })
}

/// Retrieves peer credentials on macOS using `getpeereid` and `LOCAL_PEERPID`.
#[cfg(target_os = "macos")]
pub fn peer_credentials(stream: &tokio::net::UnixStream) -> Result<PeerCredentials, IpcError> {
    use nix::sys::socket::{getsockopt, sockopt::LocalPeerPid};
    use nix::unistd::getpeereid;
    let (uid, gid) = getpeereid(stream).map_err(IpcError::PeerCredentials)?;
    let pid = getsockopt(stream, LocalPeerPid).map_err(IpcError::PeerCredentials)?;
    let pid = u32::try_from(pid).map_err(|_| IpcError::CapabilityAbsent)?;
    Ok(PeerCredentials {
        uid: uid.as_raw(),
        gid: gid.as_raw(),
        pid: Some(pid),
    })
}

/// The named-pipe/peer-credential construction is not implemented on this Unix target.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn peer_credentials(_stream: &tokio::net::UnixStream) -> Result<PeerCredentials, IpcError> {
    Err(IpcError::CapabilityAbsent)
}

/// A guard that combines an expected peer UID with a token registry.
#[derive(Clone)]
pub struct PeerAuthorization {
    expected_uid: u32,
    tokens: TokenRegistry,
}

impl PeerAuthorization {
    /// Creates a guard for one OS user and its per-client tokens.
    pub fn new(expected_uid: u32, tokens: TokenRegistry) -> Self {
        Self {
            expected_uid,
            tokens,
        }
    }

    /// Creates a guard for the current effective user on Unix.
    #[cfg(unix)]
    pub fn for_current_user(tokens: TokenRegistry) -> Self {
        use nix::unistd::geteuid;
        Self::new(geteuid().as_raw(), tokens)
    }

    /// The UID this guard accepts.
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Checks only the OS-reported peer credentials.
    pub fn authorize_peer(&self, peer: &PeerCredentials) -> Result<(), IpcError> {
        if peer.uid == self.expected_uid {
            Ok(())
        } else {
            Err(IpcError::PeerUidMismatch {
                expected: self.expected_uid,
                actual: peer.uid,
            })
        }
    }

    /// Checks both the OS-reported peer credentials and a client token.
    pub fn authorize(
        &self,
        peer: &PeerCredentials,
        token_id: TokenId,
        token: &[u8],
    ) -> Result<(), IpcError> {
        self.authorize_peer(peer)?;
        self.tokens.verify(token_id, token)
    }

    /// The shared token registry used by this guard.
    pub fn tokens(&self) -> TokenRegistry {
        self.tokens.clone()
    }
}

/// A fail-closed state guard for a process dependency.
///
/// New guards start unavailable. The supervisor or authenticated connection owner must call
/// [`PeerRequired::mark_present`] after the peer has authenticated. Any operation that needs the
/// peer calls [`PeerRequired::check`] immediately before doing work; disconnect paths call
/// [`PeerRequired::mark_missing`].
#[derive(Clone, Default)]
pub struct PeerRequired {
    present: Arc<AtomicBool>,
}

impl PeerRequired {
    /// Creates a guard whose required peer is absent.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a guard with an explicitly known present state.
    pub fn with_present(present: bool) -> Self {
        Self {
            present: Arc::new(AtomicBool::new(present)),
        }
    }

    /// Marks the peer available after authentication.
    pub fn mark_present(&self) {
        self.present.store(true, Ordering::SeqCst);
    }

    /// Marks the peer unavailable. Future checks fail closed.
    pub fn mark_missing(&self) {
        self.present.store(false, Ordering::SeqCst);
    }

    /// Whether the peer is currently marked present.
    pub fn is_present(&self) -> bool {
        self.present.load(Ordering::SeqCst)
    }

    /// Refuses the operation unless the required peer is present.
    pub fn check(&self) -> Result<(), IpcError> {
        if self.is_present() {
            Ok(())
        } else {
            Err(IpcError::PeerRequired)
        }
    }

    /// Runs a synchronous operation only while the peer is present.
    pub fn require<T>(&self, operation: impl FnOnce() -> T) -> Result<T, IpcError> {
        self.check()?;
        Ok(operation())
    }
}

/// A reusable framed stream over any Tokio byte stream.
pub struct FramedStream<S> {
    stream: S,
    limits: FrameLimits,
}

impl<S> FramedStream<S> {
    /// Wraps a stream with a bounded framing policy.
    pub fn new(stream: S, limits: FrameLimits) -> Self {
        Self { stream, limits }
    }

    /// Returns the framing policy.
    pub const fn limits(&self) -> FrameLimits {
        self.limits
    }
}

impl<S> FramedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Receives one payload.
    pub async fn recv(&mut self) -> Result<Vec<u8>, IpcError> {
        read_frame(&mut self.stream, self.limits).await
    }

    /// Sends one payload.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), IpcError> {
        write_frame(&mut self.stream, payload, self.limits).await
    }

    /// Returns the underlying byte stream.
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Borrows the underlying byte stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Mutably borrows the underlying byte stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

/// An authenticated Unix socket connection with bounded byte framing.
#[cfg(unix)]
pub struct AuthenticatedUnixStream {
    framed: FramedStream<tokio::net::UnixStream>,
    peer: PeerCredentials,
}

#[cfg(unix)]
impl AuthenticatedUnixStream {
    /// The authenticated peer credentials.
    pub const fn peer_credentials(&self) -> PeerCredentials {
        self.peer
    }

    /// Receives one post-authentication payload.
    pub async fn recv(&mut self) -> Result<Vec<u8>, IpcError> {
        self.framed.recv().await
    }

    /// Sends one post-authentication payload.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), IpcError> {
        self.framed.send(payload).await
    }

    /// Returns the bounded framing policy.
    pub const fn limits(&self) -> FrameLimits {
        self.framed.limits()
    }

    /// Returns the underlying Unix stream.
    pub fn into_inner(self) -> tokio::net::UnixStream {
        self.framed.into_inner()
    }
}

/// A Unix listener that authenticates every connection before returning it.
#[cfg(unix)]
pub struct UnixIpcListener {
    listener: tokio::net::UnixListener,
    authorization: PeerAuthorization,
    limits: FrameLimits,
}

#[cfg(unix)]
impl UnixIpcListener {
    /// Binds a secure 0700-directory/0600-socket listener with default frame limits.
    pub async fn bind(
        path: impl AsRef<Path>,
        authorization: PeerAuthorization,
    ) -> Result<Self, IpcError> {
        Self::bind_with_limits(path, authorization, FrameLimits::default()).await
    }

    /// Binds a secure listener with an explicit frame limit.
    pub async fn bind_with_limits(
        path: impl AsRef<Path>,
        authorization: PeerAuthorization,
        limits: FrameLimits,
    ) -> Result<Self, IpcError> {
        if limits.max_frame_size() < AUTH_FRAME_BYTES {
            return Err(IpcError::InvalidFrameLimit);
        }
        let listener = bind_secure_unix_socket(path).await?;
        Ok(Self {
            listener,
            authorization,
            limits,
        })
    }

    /// Accepts one connection and completes the local token handshake.
    pub async fn accept(&self) -> Result<AuthenticatedUnixStream, IpcError> {
        let (stream, _) = self.listener.accept().await?;
        let peer = peer_credentials(&stream)?;
        let mut framed = FramedStream::new(stream, self.limits);
        if let Err(error) = self.authorization.authorize_peer(&peer) {
            let _ = framed.send(AUTH_REJECT).await;
            return Err(error);
        }
        let auth = framed.recv().await?;
        let (id, token) = match parse_auth_frame(&auth) {
            Ok(parsed) => parsed,
            Err(error) => {
                let _ = framed.send(AUTH_REJECT).await;
                return Err(error);
            }
        };
        if let Err(error) = self.authorization.authorize(&peer, id, &token) {
            let _ = framed.send(AUTH_REJECT).await;
            return Err(error);
        }
        framed.send(AUTH_OK).await?;
        Ok(AuthenticatedUnixStream { framed, peer })
    }

    /// The path-bound Tokio listener, for servers that need its local address.
    pub fn local_addr(&self) -> Result<tokio::net::unix::SocketAddr, IpcError> {
        Ok(self.listener.local_addr()?)
    }
}

/// Connects and authenticates to a Unix IPC listener using default frame limits.
#[cfg(unix)]
pub async fn connect_unix(
    path: impl AsRef<Path>,
    token: &ClientToken,
) -> Result<AuthenticatedUnixStream, IpcError> {
    connect_unix_with_limits(path, token, FrameLimits::default()).await
}

/// Connects and authenticates to a Unix IPC listener with explicit frame limits.
#[cfg(unix)]
pub async fn connect_unix_with_limits(
    path: impl AsRef<Path>,
    token: &ClientToken,
    limits: FrameLimits,
) -> Result<AuthenticatedUnixStream, IpcError> {
    if limits.max_frame_size() < AUTH_FRAME_BYTES {
        return Err(IpcError::InvalidFrameLimit);
    }
    let stream = tokio::net::UnixStream::connect(path).await?;
    let peer = peer_credentials(&stream)?;
    let mut framed = FramedStream::new(stream, limits);
    framed.send(&auth_frame(token)).await?;
    let response = framed.recv().await?;
    if response != AUTH_OK {
        return Err(IpcError::TokenRejected);
    }
    Ok(AuthenticatedUnixStream { framed, peer })
}

#[cfg(unix)]
fn auth_frame(token: &ClientToken) -> Vec<u8> {
    let mut frame = Vec::with_capacity(AUTH_FRAME_BYTES);
    frame.extend_from_slice(AUTH_MAGIC);
    frame.extend_from_slice(&token.id.0.to_be_bytes());
    frame.extend_from_slice(token.as_bytes());
    frame
}

#[cfg(unix)]
fn parse_auth_frame(frame: &[u8]) -> Result<(TokenId, [u8; CLIENT_TOKEN_BYTES]), IpcError> {
    if frame.len() != AUTH_FRAME_BYTES || &frame[..AUTH_MAGIC.len()] != AUTH_MAGIC {
        return Err(IpcError::TokenRejected);
    }
    let id_start = AUTH_MAGIC.len();
    let id_end = id_start + std::mem::size_of::<u64>();
    let id_bytes: [u8; 8] = frame
        .get(id_start..id_end)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(IpcError::TokenRejected)?;
    let secret: [u8; CLIENT_TOKEN_BYTES] = frame
        .get(id_end..)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(IpcError::TokenRejected)?;
    Ok((TokenId(u64::from_be_bytes(id_bytes)), secret))
}

/// Ensures a directory exists, is owned by the current Unix user, and has mode 0700.
#[cfg(unix)]
pub fn ensure_secure_socket_dir(path: impl AsRef<Path>) -> Result<(), IpcError> {
    let path = path.as_ref();
    reject_symlink_components(path)?;
    let mut current = if path.is_absolute() {
        std::path::PathBuf::from("/")
    } else {
        std::path::PathBuf::new()
    };
    for component in path.components() {
        let std::path::Component::Normal(part) = component else {
            if matches!(component, std::path::Component::ParentDir) {
                return Err(IpcError::InsecureSocketPath);
            }
            continue;
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(IpcError::InsecureSocketPath);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(&current)?;
                let metadata = fs::symlink_metadata(&current)?;
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(IpcError::InsecureSocketPath);
                }
            }
            Err(_) => return Err(IpcError::InsecureSocketPath),
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(IpcError::InsecureSocketPath);
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(unix)]
async fn bind_secure_unix_socket(
    path: impl AsRef<Path>,
) -> Result<tokio::net::UnixListener, IpcError> {
    let path = path.as_ref();
    let parent = path.parent().ok_or(IpcError::InsecureSocketPath)?;
    ensure_secure_socket_dir(parent)?;
    reject_symlink_components(path)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
            return Err(IpcError::InsecureSocketPath);
        }
        return Err(IpcError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "socket path already exists",
        )));
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(unix)]
fn reject_symlink_components(path: &Path) -> Result<(), IpcError> {
    let mut current = if path.is_absolute() {
        std::path::PathBuf::from("/")
    } else {
        std::path::PathBuf::new()
    };
    for component in path.components() {
        match component {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => {}
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => return Err(IpcError::InsecureSocketPath),
            std::path::Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        return Err(IpcError::InsecureSocketPath);
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => return Err(IpcError::InsecureSocketPath),
                }
            }
        }
    }
    Ok(())
}

/// Validates a loopback HTTP request's Host, optional Origin, and per-client token.
pub struct LoopbackHttpGuard {
    expected_host: String,
    allowed_origins: Vec<String>,
    tokens: TokenRegistry,
}

impl LoopbackHttpGuard {
    /// Creates a loopback guard. `expected_host` must be a numeric loopback authority, with an
    /// optional port (for example `127.0.0.1` or `[::1]:9000`).
    pub fn new(
        expected_host: impl Into<String>,
        allowed_origins: impl IntoIterator<Item = impl Into<String>>,
        tokens: TokenRegistry,
    ) -> Result<Self, IpcError> {
        let expected_host = normalize_host(&expected_host.into())?;
        if !is_loopback_authority(&expected_host) {
            return Err(IpcError::InvalidLoopbackHost);
        }
        Ok(Self {
            expected_host,
            allowed_origins: allowed_origins
                .into_iter()
                .map(|origin| origin.into())
                .collect(),
            tokens,
        })
    }

    /// Checks a request. A missing Origin is accepted for non-browser clients such as curl; if
    /// an Origin is supplied, it must exactly match one of the configured allowlist entries.
    pub fn check(
        &self,
        authorization: Option<&str>,
        host: Option<&str>,
        origin: Option<&str>,
    ) -> Result<(), IpcError> {
        let host = host
            .map(normalize_host)
            .transpose()?
            .ok_or(IpcError::HostRejected)?;
        if host != self.expected_host {
            return Err(IpcError::HostRejected);
        }
        if let Some(origin) = origin
            && !self.allowed_origins.iter().any(|allowed| allowed == origin)
        {
            return Err(IpcError::OriginRejected);
        }
        let authorization = authorization.ok_or(IpcError::AuthorizationRejected)?;
        self.tokens
            .verify_authorization(authorization)
            .map_err(|_| IpcError::AuthorizationRejected)
    }

    /// The configured loopback Host authority.
    pub fn expected_host(&self) -> &str {
        &self.expected_host
    }
}

fn normalize_host(host: &str) -> Result<String, IpcError> {
    if host.is_empty() || host.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(IpcError::HostRejected);
    }
    Ok(host.to_ascii_lowercase())
}

fn is_loopback_authority(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let address = &rest[..end];
        if !address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
        {
            return false;
        }
        return rest[end + 1..].is_empty()
            || rest[end + 1..].strip_prefix(':').is_some_and(|port| {
                !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
            });
    }
    if let Ok(address) = authority.parse::<std::net::IpAddr>() {
        return address.is_loopback();
    }
    let Some((address, port)) = authority.rsplit_once(':') else {
        return false;
    };
    address.parse::<std::net::IpAddr>().is_ok_and(|address| {
        address.is_loopback() && !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// On Windows, named-pipe IPC is cfg-gated but not implemented in this build.
#[cfg(windows)]
pub struct NamedPipeListener;

/// On Windows, the named-pipe construction reports the required typed absence.
#[cfg(windows)]
impl NamedPipeListener {
    /// Returns `capability-absent` until the ACL/client-token implementation is shipped.
    pub fn bind(
        _name: impl AsRef<std::ffi::OsStr>,
        _authorization: PeerAuthorization,
    ) -> Result<Self, IpcError> {
        Err(IpcError::CapabilityAbsent)
    }
}

#[cfg(windows)]
/// Named-pipe connection is unavailable in this build.
pub async fn connect_named_pipe(
    _name: impl AsRef<std::ffi::OsStr>,
    _token: &ClientToken,
) -> Result<(), IpcError> {
    Err(IpcError::CapabilityAbsent)
}
