//! Authenticated local IPC infrastructure for Ratatoskr.
//!
//! This crate implements the local part of PRD §4.9 and §17.5: bounded, byte-oriented
//! length-prefixed framing; authenticated Unix-domain socket and Windows pipe connections; OS peer credentials;
//! per-client revocable tokens; fail-closed required-peer state; secure socket paths; and the
//! opt-in loopback HTTP authentication checks. The RCE payload itself belongs to `rtk-codec`;
//! this crate deliberately transports opaque bytes so framing can be used before that codec is
//! available.
//!
//! The local flow is [`IpcListener::bind`] on the server and [`connect_local`] on the
//! client. `accept` only accepts a socket and returns a pending connection; callers should move
//! that value into the connection task and call [`UnauthenticatedStream::authenticate`] so a
//! slow handshake cannot block acceptance of other clients.
//! HTTP servers use [`PeerListener`] instead: it exposes the raw stream only after the
//! kernel peer check; the HTTP layer must call [`TokenRegistry::verify_authorization`] on each
//! request before dispatching an operation and receives the authenticated [`TokenId`].
#![forbid(unsafe_code)]

use rand_core::CryptoRngCore;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use rtk_types::{HasOutcome, Outcome};

use std::collections::HashMap;
use std::io::ErrorKind;
#[cfg(any(unix, windows))]
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};

#[cfg(windows)]
pub mod door;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
use tokio::net::UnixListener as Listener;
#[cfg(unix)]
pub use tokio::net::UnixStream as LocalStream;
#[cfg(windows)]
pub use windows::{
    ADMINISTRATORS, LocalStream, account_id, account_named, account_sid, administers,
    connect_stream, contained, container_sid, current_account, peer_credentials,
};
#[cfg(windows)]
use windows::{Listener, accept as accept_transport};
/// Root, whom a caller is only by an elevation that no program of the operator can make alone.
#[cfg(unix)]
pub const ADMINISTRATORS: u32 = 0;
#[cfg(unix)]
pub use {
    AuthenticatedStream as AuthenticatedUnixStream, IpcListener as UnixIpcListener,
    PeerListener as UnixPeerListener, UnauthenticatedStream as UnauthenticatedUnixStream,
    connect_local as connect_unix, connect_with_server_uid as connect_unix_with_server_uid,
};
#[cfg(windows)]
pub use {IpcListener as NamedPipeListener, connect_local as connect_named_pipe};

#[cfg(target_os = "macos")]
static SANDBOXED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Whether this installed service is in the App Sandbox, by what macOS does: everybody may write to
/// `/private/tmp`, and only a policy such as the sandbox answers that with "not permitted". Which
/// policy it was no program can ask (<https://developer.apple.com/forums/thread/858464>).
#[cfg(target_os = "macos")]
pub fn observe_service_sandbox() -> bool {
    use rtk_crypto::log::{Step, note};
    *SANDBOXED.get_or_init(|| {
        let refused = tempfile::tempfile_in("/private/tmp")
            .is_err_and(|error| error.raw_os_error() == Some(nix::libc::EPERM));
        note!(
            Info,
            Step::Process,
            "an installed service tried to write outside what the App Sandbox leaves it",
            refused
        );
        refused
    })
}

/// The file that root puts into the jail of one of our services (PRD §17.5), with its name.
#[cfg(target_os = "freebsd")]
pub const ENCLOSED: &str = "/.ratatoskr-service";

/// Whether this process is in a jail (`jail(8)`). `None` is a kernel that did not say.
#[cfg(target_os = "freebsd")]
pub fn jailed() -> Option<bool> {
    static JAILED: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
    *JAILED.get_or_init(|| {
        let output = std::process::Command::new("/sbin/sysctl")
            .args(["-n", "security.jail.jailed"])
            .env_clear()
            .output()
            .ok()?;
        match output.stdout.trim_ascii() {
            b"0" => Some(false),
            b"1" => Some(true),
            _ => None,
        }
    })
}
/// Whether that jail is the one root makes for an installed service.
#[cfg(target_os = "freebsd")]
pub fn enclosed() -> bool {
    use std::os::unix::fs::MetadataExt;
    jailed() == Some(true)
        && std::fs::symlink_metadata(ENCLOSED).is_ok_and(|file| file.is_file() && file.uid() == 0)
}

/// What this process can report about its own confinement (PRD §17.5).
/// This never supplies agent execution evidence.
pub fn service_confinement() -> Option<String> {
    // First: a process in that mode can start nothing to ask with.
    #[cfg(target_os = "freebsd")]
    if capsicum::sandboxed() {
        return Some("Capability mode (Capsicum), as the kernel says. It refuses this process every path, every address and every other process. A second process of the same account, outside that mode and without the keys, opens the connections and the few files it needs.".into());
    }
    #[cfg(target_os = "freebsd")]
    if enclosed() {
        return Some("A jail of its own, not capability mode. This process sees the system's programs and configuration read-only, can write only where its account may, in its own state and socket directories, and has neither raw sockets nor other processes' memory. It uses this computer's network.".into());
    }
    #[cfg(target_os = "macos")]
    if let Some(sandboxed) = SANDBOXED.get() {
        return Some(if *sandboxed {
            "App Sandbox. This process was refused a write outside the paths its signed starter names. The sandbox launcher and the operator's agent starter run outside it.".into()
        } else {
            "Not confined. This build carries no signed App Sandbox starters, so its services have all the rights of their own accounts.".into()
        });
    }
    #[cfg(windows)]
    if rtk_crypto::private_fs::in_container() {
        let held = rtk_crypto::private_fs::network_capabilities()
            .map(|names| names.join(", "))
            .unwrap_or_else(|_| "unknown".into());
        let local = if door::unavailable_seen() {
            "A local TCP address could not be reached through the supervisor pipe during this run."
        } else {
            "Loopback TCP uses the supervisor pipe."
        };
        return Some(format!(
            "AppContainer observed. Network capabilities observed: {held}. Restricted service SID configured, not measured. {local} Local UDP and source-bound loopback connections are unavailable through that pipe. The WSL launcher runs outside the container under its ordinary service token."
        ));
    }
    None
}

/// Keep this value alive while serving. On Windows it owns the supervisor's
/// loopback registration, including the externally visible port.
pub struct Listening {
    pub socket: tokio::net::TcpListener,
    pub address: std::net::SocketAddr,
    #[cfg(windows)]
    _registration: Option<door::Registration>,
}

pub async fn listen(address: std::net::SocketAddr) -> std::io::Result<Listening> {
    #[cfg(windows)]
    if address.ip().is_loopback() && rtk_crypto::private_fs::in_container() {
        return door::listen(address).await;
    }
    let socket = tokio::net::TcpListener::bind(address).await?;
    Ok(Listening {
        address: socket.local_addr()?,
        socket,
        #[cfg(windows)]
        _registration: None,
    })
}

/// The Unix effective UID, or zero on Windows, where `account_id` numbers the other accounts.
/// Windows authorization compares the full token SID at the OS boundary.
#[cfg(any(unix, windows))]
pub fn current_user_id() -> u32 {
    #[cfg(unix)]
    {
        nix::unistd::geteuid().as_raw()
    }
    #[cfg(windows)]
    {
        0
    }
}

#[cfg(unix)]
pub async fn connect_stream(path: impl AsRef<Path>) -> Result<LocalStream, IpcError> {
    rtk_crypto::log::observe(rtk_crypto::log::Step::Ipc, None, async {
        Ok(LocalStream::connect(path).await?)
    })
    .await
}

#[cfg(unix)]
async fn accept_transport(listener: &Listener) -> Result<LocalStream, IpcError> {
    Ok(listener.accept().await?.0)
}

/// The maximum size of one IPC payload, in bytes: a MiB of content, which a webhook event may have
/// (PRD §25 C1), and the call around it.
pub const MAX_FRAME_SIZE: usize = 1024 * 1024 + 64 * 1024;

/// The number of random bytes in every client token.
pub const CLIENT_TOKEN_BYTES: usize = 32;

/// The deadline applied to both sides of the local authentication handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);

const FRAME_PREFIX_BYTES: usize = std::mem::size_of::<u32>();
#[cfg(any(unix, windows))]
const AUTH_MAGIC: &[u8; 8] = b"RTKIPC\0\x01";
#[cfg(any(unix, windows))]
const AUTH_OK: &[u8] = b"RTKIPC-OK";
#[cfg(any(unix, windows))]
const AUTH_REJECT: &[u8] = b"RTKIPC-REJECT";
#[cfg(any(unix, windows))]
const AUTH_FRAME_BYTES: usize = AUTH_MAGIC.len() + std::mem::size_of::<u64>() + CLIENT_TOKEN_BYTES;
#[cfg(any(unix, windows))]
const AUTH_RESPONSE_MAX_BYTES: usize = AUTH_REJECT.len();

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
    /// The named pipe's Windows security descriptor did not authenticate this peer.
    #[cfg(windows)]
    #[error("peer credentials: {0}")]
    PeerCredentials(#[source] std::io::Error),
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
    /// The authentication handshake exceeded its deadline.
    #[error("IPC handshake timed out")]
    HandshakeTimedOut,
    /// A frame's advertised or actual size exceeds the configured limit.
    #[error("frame size {size} exceeds limit {limit}")]
    FrameTooLarge { size: usize, limit: usize },
    /// A frame or authentication payload is not valid for this binding.
    #[error("malformed IPC frame")]
    MalformedFrame,
    /// The peer closed the stream before a complete frame arrived.
    #[error("unexpected end of IPC stream")]
    UnexpectedEof,
    /// A secure socket directory or socket path failed validation.
    #[error("insecure socket path")]
    InsecureSocketPath,
    /// A private directory could not be made, or others than this account may use it.
    #[cfg(windows)]
    #[error("insecure directory: {0}")]
    InsecureDirectory(#[source] std::io::Error),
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
            | IpcError::AuthorizationRejected
            | IpcError::InsecureSocketPath => Outcome::PolicyDenied,
            #[cfg(windows)]
            IpcError::InsecureDirectory(_) => Outcome::PolicyDenied,
            // Authentication has not completed, so no operation can have started.
            IpcError::PeerRequired | IpcError::HandshakeTimedOut => Outcome::TargetUnavailable,
            IpcError::CapabilityAbsent => Outcome::CapabilityAbsent,
            IpcError::FrameTooLarge { .. }
            | IpcError::MalformedFrame
            | IpcError::UnexpectedEof
            | IpcError::InvalidLoopbackHost => Outcome::Malformed,
            IpcError::Io(_) | IpcError::Randomness => Outcome::Failed,
            #[cfg(any(unix, windows))]
            IpcError::PeerCredentials(_) => Outcome::Failed,
        }
    }
}

/// Reads one big-endian u32 length-prefixed payload. The caller's limit is capped at
/// [`MAX_FRAME_SIZE`], and the payload is reassembled incrementally so a peer-controlled prefix
/// never causes an allocation above that cap. Do not cancel this future after it starts reading a
/// frame; cancellation in the middle of a frame consumes an unknown prefix of the stream.
pub async fn read_frame<R>(reader: &mut R, max_frame_size: usize) -> Result<Vec<u8>, IpcError>
where
    R: AsyncRead + Unpin,
{
    let limit = max_frame_size.min(MAX_FRAME_SIZE);
    let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(map_read_error)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size > limit {
        return Err(IpcError::FrameTooLarge { size, limit });
    }
    let mut payload = Vec::with_capacity(size.min(8192));
    let read = reader
        .take(size as u64)
        .read_to_end(&mut payload)
        .await
        .map_err(map_read_error)?;
    if read != size {
        return Err(IpcError::UnexpectedEof);
    }
    Ok(payload)
}

/// Read a bounded secret frame into a zeroizing allocation before awaiting payload
/// bytes. The allocation never grows; partial reads and cancellation wipe it too.
/// Discard the connection after cancelling or failing a frame read.
pub async fn read_secret_frame<R>(
    reader: &mut R,
    max_frame_size: usize,
) -> Result<Zeroizing<Vec<u8>>, IpcError>
where
    R: AsyncRead + Unpin,
{
    let limit = max_frame_size.min(MAX_FRAME_SIZE);
    let mut prefix = [0; FRAME_PREFIX_BYTES];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(map_read_error)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size > limit {
        return Err(IpcError::FrameTooLarge { size, limit });
    }
    let mut payload = Zeroizing::new(vec![0; size]);
    reader
        .read_exact(&mut payload)
        .await
        .map_err(map_read_error)?;
    Ok(payload)
}

/// Writes one big-endian u32 length-prefixed payload after enforcing the caller's capped limit.
/// Do not cancel this future after it starts writing a frame; cancellation can leave a partial
/// frame on the stream.
pub async fn write_frame<W>(
    writer: &mut W,
    payload: &[u8],
    max_frame_size: usize,
) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
{
    let limit = max_frame_size.min(MAX_FRAME_SIZE);
    if payload.len() > limit {
        return Err(IpcError::FrameTooLarge {
            size: payload.len(),
            limit,
        });
    }
    let size = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        size: payload.len(),
        limit,
    })?;
    writer.write_all(&size.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    Ok(())
}

/// A local request can carry one fixed diagnostic prefix before its ordinary frame.
/// The escape length exceeds every valid frame size. Replies, raw streams, secret chunks
/// and every remote transport keep their framing. Neither identity nor authority comes from it.
pub async fn write_call<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    limit: usize,
) -> Result<(), IpcError> {
    if payload.len() <= limit.min(MAX_FRAME_SIZE)
        && let Some(id) = rtk_crypto::log::Context::current().local_story()
    {
        writer.write_all(&u32::MAX.to_be_bytes()).await?;
        writer.write_all(id.wire().as_bytes()).await?;
    }
    write_frame(writer, payload, limit).await
}

pub async fn read_call<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<(rtk_crypto::log::Context, Zeroizing<Vec<u8>>), IpcError> {
    use rtk_crypto::log::{Context, Story};
    let mut prefix = [0; 4];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(map_read_error)?;
    if u32::from_be_bytes(prefix) != u32::MAX {
        let frame = read_secret_frame(&mut prefix.as_slice().chain(reader), limit).await?;
        return Ok((Context::current(), frame));
    }
    let mut id = [0; 32];
    reader.read_exact(&mut id).await.map_err(map_read_error)?;
    let story = std::str::from_utf8(&id)
        .ok()
        .and_then(Story::local)
        .ok_or(IpcError::MalformedFrame)?;
    Ok((
        Context::incoming(Some(story)),
        read_secret_frame(reader, limit).await?,
    ))
}

fn map_read_error(error: std::io::Error) -> IpcError {
    if error.kind() == ErrorKind::UnexpectedEof {
        IpcError::UnexpectedEof
    } else {
        IpcError::Io(error)
    }
}

/// A stable, non-secret identifier for one client token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenId(u64);
impl TokenId {
    /// The number itself, which a restored credential keeps.
    pub const fn as_u64(self) -> u64 {
        self.0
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
            secret: self.secret.clone(),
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

    /// Returns the complete `Authorization` header value (`Bearer <token>`).
    pub fn authorization_header(&self) -> BearerToken {
        let encoded = encode_token(self.id, &self.secret);
        let mut value = Zeroizing::new(String::with_capacity(7 + encoded.len()));
        value.push_str("Bearer ");
        value.push_str(encoded.as_str());
        BearerToken::new(value)
    }
}

/// An encoded bearer value containing a token ID and token secret.
///
/// This wrapper intentionally does not implement `Debug`, `Display`, or serialization. Callers
/// pass it to an HTTP client with [`BearerToken::as_str`], then let it drop.
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    /// Import an issued Authorization value at the credential-transfer boundary. Parsing
    /// validates its shape; only the server's registry can authenticate it.
    pub fn from_authorization(value: Zeroizing<String>) -> Result<Self, IpcError> {
        parse_bearer(bearer_payload(&value)?)?;
        Ok(Self(value))
    }
    fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// The header-safe string representation.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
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
        state.next_id = state.next_id.wrapping_add(1);
        state.records.insert(
            id,
            TokenRecord {
                secret: secret.clone(),
            },
        );
        Ok(ClientToken { id, secret })
    }

    /// Restore a credential opened from the daemon's encrypted local store. An occupied ID
    /// is refused, so restoration can never overwrite the bootstrap owner or another agent.
    pub fn restore_issued(&self, authorization: &BearerToken) -> Result<TokenId, IpcError> {
        let (id, secret) = parse_bearer(bearer_payload(authorization.as_str())?)?;
        let next = id.0.checked_add(1).ok_or(IpcError::TokenRejected)?;
        let mut state = lock_unpoisoned(&self.state);
        if id.0 == 0 || state.records.contains_key(&id) {
            return Err(IpcError::TokenRejected);
        }
        state.next_id = state.next_id.max(next);
        state.records.insert(id, TokenRecord { secret });
        Ok(id)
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
    pub fn verify_bearer(&self, value: &str) -> Result<TokenId, IpcError> {
        let (id, secret) = parse_bearer(value)?;
        self.verify(id, &*secret).map(|()| id)
    }

    /// Checks a complete `Authorization: Bearer ...` header value. The authentication scheme is
    /// matched case-insensitively as required by RFC 9110 §11.1.
    pub fn verify_authorization(&self, header: &str) -> Result<TokenId, IpcError> {
        self.verify_bearer(bearer_payload(header)?)
    }
}

fn bearer_payload(header: &str) -> Result<&str, IpcError> {
    const SCHEME: &[u8] = b"Bearer ";
    let bytes = header.as_bytes();
    if bytes.len() <= SCHEME.len() || !bytes[..SCHEME.len()].eq_ignore_ascii_case(SCHEME) {
        return Err(IpcError::TokenRejected);
    }
    Ok(&header[SCHEME.len()..])
}
fn parse_bearer(value: &str) -> Result<(TokenId, Zeroizing<[u8; CLIENT_TOKEN_BYTES]>), IpcError> {
    let (id, secret) = value.split_once('.').ok_or(IpcError::TokenRejected)?;
    if id.is_empty()
        || (id.len() > 1 && id.starts_with('0'))
        || !id.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(IpcError::TokenRejected);
    }
    let id = TokenId(id.parse().map_err(|_| IpcError::TokenRejected)?);
    let secret = decode_token_hex(secret).ok_or(IpcError::TokenRejected)?;
    Ok((id, secret))
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn constant_time_token_eq(expected: &[u8; CLIENT_TOKEN_BYTES], candidate: &[u8]) -> bool {
    let mut padded = Zeroizing::new([0_u8; CLIENT_TOKEN_BYTES]);
    let copied = candidate.len().min(CLIENT_TOKEN_BYTES);
    padded[..copied].copy_from_slice(&candidate[..copied]);
    let bytes_equal = expected.ct_eq(&*padded);
    let length_equal = (candidate.len() as u64).ct_eq(&(CLIENT_TOKEN_BYTES as u64));
    bool::from(bytes_equal & length_equal)
}

fn encode_token(id: TokenId, secret: &[u8; CLIENT_TOKEN_BYTES]) -> Zeroizing<String> {
    let mut encoded = Zeroizing::new(String::with_capacity(24 + CLIENT_TOKEN_BYTES * 2));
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

fn decode_token_hex(value: &str) -> Option<Zeroizing<[u8; CLIENT_TOKEN_BYTES]>> {
    if value.len() != CLIENT_TOKEN_BYTES * 2 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut decoded = Zeroizing::new([0_u8; CLIENT_TOKEN_BYTES]);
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

/// Local peer identity. On Windows, uid and gid are opaque same-account
/// selectors. Zero does not indicate an administrator or a Unix root user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Effective user ID of the peer.
    pub uid: u32,
    /// Effective group ID of the peer.
    pub gid: u32,
    /// Peer process ID where the platform exposes it.
    pub pid: Option<u32>,
}

/// Retrieves peer credentials from a connected Unix stream using the platform's kernel API.
#[cfg(target_os = "linux")]
pub fn peer_credentials(stream: &tokio::net::UnixStream) -> Result<PeerCredentials, IpcError> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials as PeerCredentialsOpt};
    let credentials = getsockopt(stream, PeerCredentialsOpt).map_err(IpcError::PeerCredentials)?;
    let pid = u32::try_from(credentials.pid()).map_err(|_| {
        IpcError::Io(std::io::Error::new(
            ErrorKind::InvalidData,
            "peer process ID is outside the supported range",
        ))
    })?;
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
    let pid = u32::try_from(pid).map_err(|_| {
        IpcError::Io(std::io::Error::new(
            ErrorKind::InvalidData,
            "peer process ID is outside the supported range",
        ))
    })?;
    Ok(PeerCredentials {
        uid: uid.as_raw(),
        gid: gid.as_raw(),
        pid: Some(pid),
    })
}

/// Retrieves peer credentials on FreeBSD using `getpeereid`. The process ID is in the kernel's
/// answer to `LOCAL_PEERCRED` too, but `nix` does not hand it on.
#[cfg(target_os = "freebsd")]
pub fn peer_credentials(stream: &tokio::net::UnixStream) -> Result<PeerCredentials, IpcError> {
    let (uid, gid) = nix::unistd::getpeereid(stream).map_err(IpcError::PeerCredentials)?;
    Ok(PeerCredentials {
        uid: uid.as_raw(),
        gid: gid.as_raw(),
        pid: None,
    })
}

/// The named-pipe/peer-credential construction is not implemented on this Unix target.
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))
))]
pub fn peer_credentials(_stream: &tokio::net::UnixStream) -> Result<PeerCredentials, IpcError> {
    Err(IpcError::CapabilityAbsent)
}

/// A guard that combines an expected peer UID with a token registry and a counted peer lease.
#[derive(Clone)]
pub struct PeerAuthorization {
    expected_uid: u32,
    tokens: TokenRegistry,
    required: PeerRequired,
}

impl PeerAuthorization {
    /// Creates a guard for one OS user and its per-client tokens.
    pub fn new(expected_uid: u32, tokens: TokenRegistry) -> Self {
        Self {
            expected_uid,
            tokens,
            required: PeerRequired::new(),
        }
    }

    /// Creates a guard for the current effective user on this host.
    #[cfg(any(unix, windows))]
    pub fn for_current_user(tokens: TokenRegistry) -> Self {
        Self::new(current_user_id(), tokens)
    }

    /// Returns the fail-closed state shared by authenticated connections from this listener.
    pub fn required_peer(&self) -> PeerRequired {
        self.required.clone()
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
}

/// A fail-closed state guard for a process dependency. It starts unavailable and becomes present
/// only while one or more authenticated streams hold a lease. Accepted streams acquire a lease
/// from their authorization guard; clients attach one with [`AuthenticatedStream::hold`].
/// The count prevents an older connection from clearing a newer reconnect.
///
/// This guard does not monitor sockets: a lease is released when `recv` observes a framing or
/// transport error, `send` observes an I/O error, or the stream is dropped. The holder must keep
/// a `recv` pending while idle and continue receiving frames to observe peer loss. Token
/// revocation does not close streams or release leases; services must check
/// [`TokenRegistry::is_active`] and drop revoked streams themselves.
#[derive(Clone, Default)]
pub struct PeerRequired {
    connections: Arc<AtomicUsize>,
}

impl PeerRequired {
    /// Creates a guard whose required peer is absent.
    pub fn new() -> Self {
        Self::default()
    }

    fn is_present(&self) -> bool {
        self.connections.load(Ordering::SeqCst) != 0
    }

    /// Refuses the operation unless the required peer is present.
    pub fn check(&self) -> Result<(), IpcError> {
        if self.is_present() {
            Ok(())
        } else {
            Err(IpcError::PeerRequired)
        }
    }

    #[cfg(any(unix, windows))]
    fn acquire(&self) -> PeerLease {
        self.connections.fetch_add(1, Ordering::SeqCst);
        PeerLease(self.clone())
    }
}

#[cfg(any(unix, windows))]
struct PeerLease(PeerRequired);

#[cfg(any(unix, windows))]
impl Drop for PeerLease {
    fn drop(&mut self) {
        let _ = self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An authenticated local connection with bounded byte framing and token identity.
///
/// Required-peer leases track failures observed by `recv`/`send`, not background liveness.
/// Keep a `recv` pending while idle to observe peer loss, and discard the stream after a framing
/// or transport error. [`TokenRegistry::revoke`] does not release the lease; the service must
/// check [`TokenRegistry::is_active`] and drop revoked streams.
#[cfg(any(unix, windows))]
pub struct AuthenticatedStream {
    stream: LocalStream,
    peer: PeerCredentials,
    token_id: TokenId,
    lease: Option<PeerLease>,
}

#[cfg(any(unix, windows))]
impl AuthenticatedStream {
    /// Holds a lease for this peer dependency until the stream observes failure or is dropped.
    /// Replaces any lease already held by this stream.
    pub fn hold(mut self, required: &PeerRequired) -> Self {
        self.lease = Some(required.acquire());
        self
    }

    /// The authenticated peer credentials.
    pub const fn peer_credentials(&self) -> PeerCredentials {
        self.peer
    }

    /// The token identity authenticated for this connection. Services should call
    /// [`TokenRegistry::is_active`] for this ID per request or before handling a revoke event.
    pub const fn token_id(&self) -> TokenId {
        self.token_id
    }

    pub async fn send_call(&mut self, payload: &[u8]) -> Result<(), IpcError> {
        let result = write_call(&mut self.stream, payload, MAX_FRAME_SIZE).await;
        if matches!(result, Err(IpcError::Io(_))) {
            self.lease.take();
        }
        result
    }
    pub async fn recv_call(
        &mut self,
    ) -> Result<(rtk_crypto::log::Context, Zeroizing<Vec<u8>>), IpcError> {
        let result = read_call(&mut self.stream, MAX_FRAME_SIZE).await;
        if result.is_err() {
            self.lease.take();
        }
        result
    }

    /// Receives one post-authentication payload. Do not cancel this future after it starts
    /// reading a frame; cancellation in the middle consumes an unknown prefix of the stream.
    pub async fn recv(&mut self) -> Result<Vec<u8>, IpcError> {
        let result = read_frame(&mut self.stream, MAX_FRAME_SIZE).await;
        if result.is_err() {
            self.lease.take();
        }
        result
    }

    /// Receive a secret payload with zeroizing storage throughout the read. The
    /// caller caps this frame at the remaining bytes of its declared value.
    pub async fn recv_secret(&mut self, limit: usize) -> Result<Zeroizing<Vec<u8>>, IpcError> {
        let result = read_secret_frame(&mut self.stream, limit).await;
        if result.is_err() {
            self.lease.take();
        }
        result
    }

    /// Sends one post-authentication payload. Do not cancel this future after it starts writing
    /// a frame; cancellation can leave a partial frame on the stream.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), IpcError> {
        let result = write_frame(&mut self.stream, payload, MAX_FRAME_SIZE).await;
        if matches!(result, Err(IpcError::Io(_))) {
            self.lease.take();
        }
        result
    }
}

/// A just-accepted local connection whose authentication has not run yet.
#[cfg(any(unix, windows))]
pub struct UnauthenticatedStream {
    stream: LocalStream,
    authorization: PeerAuthorization,
}

#[cfg(any(unix, windows))]
impl UnauthenticatedStream {
    /// Completes peer and token authentication under [`HANDSHAKE_TIMEOUT`].
    pub async fn authenticate(self) -> Result<AuthenticatedStream, IpcError> {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, self.authenticate_inner())
            .await
            .map_err(|_| IpcError::HandshakeTimedOut)?
    }

    async fn authenticate_inner(mut self) -> Result<AuthenticatedStream, IpcError> {
        let peer = peer_credentials(&self.stream)?;
        if let Err(error) = self.authorization.authorize_peer(&peer) {
            let _ = write_frame(&mut self.stream, AUTH_REJECT, AUTH_RESPONSE_MAX_BYTES).await;
            return Err(error);
        }
        let auth = Zeroizing::new(read_frame(&mut self.stream, AUTH_FRAME_BYTES).await?);
        let (id, token) = match parse_auth_frame(&auth) {
            Ok(parsed) => parsed,
            Err(error) => {
                let _ = write_frame(&mut self.stream, AUTH_REJECT, AUTH_RESPONSE_MAX_BYTES).await;
                return Err(error);
            }
        };
        if let Err(error) = self.authorization.authorize(&peer, id, &*token) {
            let _ = write_frame(&mut self.stream, AUTH_REJECT, AUTH_RESPONSE_MAX_BYTES).await;
            return Err(error);
        }
        let lease = self.authorization.required.acquire();
        write_frame(&mut self.stream, AUTH_OK, AUTH_RESPONSE_MAX_BYTES).await?;
        Ok(AuthenticatedStream {
            stream: self.stream,
            peer,
            token_id: id,
            lease: Some(lease),
        })
    }
}

/// A local listener that accepts connections and authenticates them in caller-owned tasks.
#[cfg(any(unix, windows))]
pub struct IpcListener {
    listener: Listener,
    authorization: PeerAuthorization,
}

/// A hardened local listener for HTTP/1.1 or another caller-owned protocol (§17.5).
/// Only OS identity is checked here. A returned stream is **not token authenticated**:
/// the HTTP layer must verify each request's per-agent Authorization token before dispatch.
#[cfg(any(unix, windows))]
pub struct PeerListener {
    listener: Listener,
    /// The one user a listener admits, or the several of a listener bound for a system
    /// install's service identities.
    expected_uids: Vec<u32>,
}

#[cfg(any(unix, windows))]
impl PeerListener {
    /// Binds with the same path, stale-socket and permission checks as [`IpcListener::bind`].
    /// On Windows only the account with that number can open the pipe.
    /// On Unix use the current effective UID for a 0700 directory and 0600 socket.
    /// A different Unix UID uses a 0711 parent directory and 0666 socket. Kernel peer
    /// credentials remain the authentication gate. A bare filename uses the current directory.
    pub async fn bind(path: impl AsRef<Path>, expected_uid: u32) -> Result<Self, IpcError> {
        Ok(Self {
            listener: bind_transport(path, expected_uid).await?,
            expected_uids: vec![expected_uid],
        })
    }

    /// As [`Self::bind`], admitting any of `expected_uids`: a system install's custodian
    /// listens for its gate, another service identity, and for the local creator who streams a
    /// value to it (PRD §17.5). [`Self::accept`] names the peer, so the caller can still hold
    /// each user to its own requests.
    #[cfg(windows)]
    pub async fn bind_for(path: impl AsRef<Path>, expected_uids: &[u32]) -> Result<Self, IpcError> {
        Ok(Self {
            listener: windows::bind(path, expected_uids).await?,
            expected_uids: expected_uids.to_vec(),
        })
    }
    /// As [`Self::bind`], admitting any of `expected_uids`, each by a socket permission check and
    /// the kernel's word.
    #[cfg(unix)]
    pub async fn bind_for(path: impl AsRef<Path>, expected_uids: &[u32]) -> Result<Self, IpcError> {
        let own = current_user_id();
        let widest = expected_uids
            .iter()
            .copied()
            .find(|uid| *uid != own)
            .unwrap_or(own);
        Ok(Self {
            listener: bind_transport(path, widest).await?,
            expected_uids: expected_uids.to_vec(),
        })
    }

    /// The listening socket, to hand to another process of this account.
    #[cfg(unix)]
    pub fn into_descriptor(self) -> Result<std::os::fd::OwnedFd, IpcError> {
        Ok(self.listener.into_std()?.into())
    }
    /// A socket that another process of this account bound with [`Self::bind_for`]. That one made
    /// the checks on its path; this listener makes those on who connects.
    #[cfg(unix)]
    pub fn from_descriptor(
        socket: std::os::fd::OwnedFd,
        expected_uids: &[u32],
    ) -> Result<Self, IpcError> {
        let listener = std::os::unix::net::UnixListener::from(socket);
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener: Listener::from_std(listener)?,
            expected_uids: expected_uids.to_vec(),
        })
    }

    /// Accepts and checks kernel credentials before exposing any application bytes. A refused
    /// connection is closed; the listener remains usable. `PeerUidMismatch` and
    /// `PeerCredentials` are per-connection errors, so an accept loop should drop that peer and
    /// continue accepting. No bytes are read or written here, so a silent peer cannot delay
    /// acceptance. Callers own HTTP limits and deadlines.
    pub async fn accept(&self) -> Result<(LocalStream, PeerCredentials), IpcError> {
        let stream = accept_transport(&self.listener).await?;
        let peer = peer_credentials(&stream)?;
        if !self.expected_uids.contains(&peer.uid) {
            return Err(IpcError::PeerUidMismatch {
                expected: self.expected_uids.first().copied().unwrap_or(u32::MAX),
                actual: peer.uid,
            });
        }
        Ok((stream, peer))
    }
}

#[cfg(any(unix, windows))]
impl IpcListener {
    /// On Windows the kernel checks the connecting token against the pipe's ACL, which names one
    /// account beside the server's own at most.
    /// On Unix a same-user listener uses a 0700 directory and 0600 socket. A
    /// listener whose allowed peer UID differs from the server UID uses a 0711 directory and
    /// 0666 socket, with `SO_PEERCRED` and the per-client token remaining the authentication gate.
    /// The path's parent is the socket directory (the current directory for a bare name), and
    /// its permissions are set accordingly.
    pub async fn bind(
        path: impl AsRef<Path>,
        authorization: PeerAuthorization,
    ) -> Result<Self, IpcError> {
        let listener = bind_transport(path, authorization.expected_uid).await?;
        Ok(Self {
            listener,
            authorization,
        })
    }

    /// Accepts one connection without looking up peer credentials or waiting for authentication.
    /// The returned value should be moved into a per-connection task that calls
    /// [`UnauthenticatedStream::authenticate`], which also owns credential lookup failures.
    pub async fn accept(&self) -> Result<UnauthenticatedStream, IpcError> {
        let stream = accept_transport(&self.listener).await?;
        Ok(UnauthenticatedStream {
            stream,
            authorization: self.authorization.clone(),
        })
    }
}

/// Connects and authenticates to an IPC listener running as this user.
#[cfg(any(unix, windows))]
pub async fn connect_local(
    path: impl AsRef<Path>,
    token: &ClientToken,
) -> Result<AuthenticatedStream, IpcError> {
    connect_with_server_uid(path, token, current_user_id()).await
}

/// Connects and authenticates to a local IPC listener after checking its expected server UID
/// before sending the client token. This is used by system installs where the custodian has a
/// dedicated UID.
#[cfg(any(unix, windows))]
pub async fn connect_with_server_uid(
    path: impl AsRef<Path>,
    token: &ClientToken,
    expected_server_uid: u32,
) -> Result<AuthenticatedStream, IpcError> {
    rtk_crypto::log::observe(
        rtk_crypto::log::Step::Authentication,
        Some(HANDSHAKE_TIMEOUT),
        async {
            let stream = connect_stream(path).await?;
            let peer = peer_credentials(&stream)?;
            if peer.uid != expected_server_uid {
                return Err(IpcError::PeerUidMismatch {
                    expected: expected_server_uid,
                    actual: peer.uid,
                });
            }
            let token_id = token.id();
            let mut stream = stream;
            tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let frame = auth_frame(token);
                write_frame(&mut stream, &frame, AUTH_FRAME_BYTES).await?;
                let response = read_frame(&mut stream, AUTH_RESPONSE_MAX_BYTES).await?;
                if response != AUTH_OK {
                    return Err(IpcError::TokenRejected);
                }
                Ok::<(), IpcError>(())
            })
            .await
            .map_err(|_| IpcError::HandshakeTimedOut)??;
            Ok(AuthenticatedStream {
                stream,
                peer,
                token_id,
                lease: None,
            })
        },
    )
    .await
}

#[cfg(any(unix, windows))]
fn auth_frame(token: &ClientToken) -> Zeroizing<Vec<u8>> {
    let mut frame = Zeroizing::new(Vec::with_capacity(AUTH_FRAME_BYTES));
    frame.extend_from_slice(AUTH_MAGIC);
    frame.extend_from_slice(&token.id.0.to_be_bytes());
    frame.extend_from_slice(token.as_bytes());
    frame
}

#[cfg(any(unix, windows))]
fn parse_auth_frame(
    frame: &[u8],
) -> Result<(TokenId, Zeroizing<[u8; CLIENT_TOKEN_BYTES]>), IpcError> {
    if frame.len() != AUTH_FRAME_BYTES
        || frame.get(..AUTH_MAGIC.len()) != Some(AUTH_MAGIC.as_slice())
    {
        return Err(IpcError::TokenRejected);
    }
    let id_start = AUTH_MAGIC.len();
    let id_end = id_start + std::mem::size_of::<u64>();
    let id_bytes: [u8; 8] = frame
        .get(id_start..id_end)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(IpcError::TokenRejected)?;
    let secret: Zeroizing<[u8; CLIENT_TOKEN_BYTES]> = frame
        .get(id_end..)
        .and_then(|bytes| bytes.try_into().ok())
        .map(Zeroizing::new)
        .ok_or(IpcError::TokenRejected)?;
    Ok((TokenId(u64::from_be_bytes(id_bytes)), secret))
}

#[cfg(all(test, unix))]
mod parser_tests {
    use super::{decode_token_hex, parse_auth_frame, socket_parent};
    use proptest::prelude::*;
    use std::path::Path;

    #[test]
    fn bare_socket_path_uses_current_directory_as_parent() {
        assert_eq!(socket_parent(Path::new("x.sock")), Path::new("."));
    }

    proptest! {
        #[test]
        fn auth_frame_parser_never_panics(frame in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse_auth_frame(&frame);
        }

        #[test]
        fn token_hex_parser_never_panics(value in any::<String>()) {
            let _ = decode_token_hex(&value);
        }
    }
}

/// Create or verify an owner-only Windows state directory with inheritable access.
#[cfg(windows)]
pub fn ensure_secure_socket_dir(path: impl AsRef<Path>) -> Result<(), IpcError> {
    rtk_crypto::private_fs::directory(path).map_err(|e| {
        if e.kind() == ErrorKind::PermissionDenied {
            IpcError::InsecureDirectory(e)
        } else {
            IpcError::Io(e)
        }
    })
}

/// Ensures a directory exists, is owned by the current Unix user, and has mode 0700. Only the
/// final directory is checked for symlinks; system directories such as `/var` and `/tmp` may be
/// symlinked ancestors on supported Unix platforms.
#[cfg(unix)]
pub fn ensure_secure_socket_dir(path: impl AsRef<Path>) -> Result<(), IpcError> {
    ensure_socket_dir(path.as_ref(), 0o700)
}

#[cfg(unix)]
fn ensure_socket_dir(path: &Path, mode: u32) -> Result<(), IpcError> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    reject_parent_components(path)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(IpcError::InsecureSocketPath);
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(windows)]
async fn bind_transport(path: impl AsRef<Path>, expected_uid: u32) -> Result<Listener, IpcError> {
    windows::bind(path, &[expected_uid]).await
}

#[cfg(unix)]
async fn bind_transport(
    path: impl AsRef<Path>,
    expected_uid: u32,
) -> Result<tokio::net::UnixListener, IpcError> {
    let path = path.as_ref();
    if path.as_os_str().is_empty() {
        return Err(IpcError::InsecureSocketPath);
    }
    let parent = socket_parent(path);
    let server_uid = nix::unistd::geteuid().as_raw();
    let cross_uid = expected_uid != server_uid;
    ensure_socket_dir(parent, if cross_uid { 0o711 } else { 0o700 })?;
    reject_socket_path(path)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
            return Err(IpcError::InsecureSocketPath);
        }
        if metadata.uid() != server_uid {
            return Err(already_exists());
        }
        match tokio::net::UnixStream::connect(path).await {
            Ok(_) => return Err(already_exists()),
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                fs::remove_file(path)?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(already_exists()),
        }
    }
    reject_socket_path(path)?;
    let listener = tokio::net::UnixListener::bind(path)?;
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if cross_uid { 0o666 } else { 0o600 }),
    )?;
    Ok(listener)
}

#[cfg(unix)]
fn socket_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn already_exists() -> IpcError {
    IpcError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "socket path already exists",
    ))
}

#[cfg(unix)]
fn reject_parent_components(path: &Path) -> Result<(), IpcError> {
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        Err(IpcError::InsecureSocketPath)
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn reject_socket_path(path: &Path) -> Result<(), IpcError> {
    reject_parent_components(path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(IpcError::InsecureSocketPath),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(IpcError::Io(error)),
    }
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
        self.check_source(host, origin)?;
        let authorization = authorization.ok_or(IpcError::AuthorizationRejected)?;
        self.tokens
            .verify_authorization(authorization)
            .map(|_| ())
            .map_err(|_| IpcError::AuthorizationRejected)
    }

    /// The part of [`Self::check`] that needs no token: whether a page of `origin` may call here at
    /// all. A browser asks this before it sends the token.
    pub fn check_source(&self, host: Option<&str>, origin: Option<&str>) -> Result<(), IpcError> {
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
        Ok(())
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
