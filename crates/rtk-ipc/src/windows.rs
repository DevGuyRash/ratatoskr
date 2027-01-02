//! PRD §§4.9 and 17.5. Local-only Windows named pipes, each for one account.
//! Windows checks the connecting token against the pipe's DACL. Before
//! sending private frames we also check the owner and ACL on the open pipe.
//!
//! A pipe either stays within the account that made it, or, in a system install, admits exactly
//! one other account. Which of several accounts a caller is follows from the pipe it could open:
//! a listener for several has a pipe for each.
//!
//! An installed service runs in an AppContainer of its own (`docs/notes/service-confinement.md`).
//! Its pipes are then under a name that only its container can make, and their lists name the
//! containers of the two accounts beside the accounts: Windows asks for both.
use super::{IpcError, PeerCredentials};
use interprocess::os::windows::{
    named_pipe::{
        PipeListenerOptions,
        pipe_mode::Bytes,
        tokio::{PipeListener, PipeStream},
    },
    security_descriptor::SecurityDescriptor,
};
use rtk_crypto::private_fs::{canonical, in_container};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    pin::Pin,
    sync::{Mutex, PoisonError},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use widestring::U16CString;
use windows_permissions::{
    LocalBox, Sid, Trustee,
    constants::{SeObjectType, SecurityInformation, SidNameUse},
    utilities::current_process_sid,
    wrappers::{ConvertSidToStringSid, GetSecurityInfo, LookupAccountName},
};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{
        FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES,
        FILE_WRITE_DATA, FILE_WRITE_EA, SECURITY_IDENTIFICATION,
    },
};

/// What an admitted account may do with a pipe. `FILE_CREATE_PIPE_INSTANCE` is not in it: whoever
/// had that could serve the pipe in its owner's place.
const CLIENT_ACCESS: u32 =
    FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

/// The local number of the Administrators group. Only an elevated process has that group in
/// force, so a caller admitted by it is what root is on Unix.
pub const ADMINISTRATORS: u32 = u32::MAX;
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// The other accounts this process deals with, by full SID. An account's number is its place here
/// plus one and means nothing outside this process.
static ACCOUNTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn sid_text(sid: &Sid) -> io::Result<String> {
    ConvertSidToStringSid(sid)?
        .into_string()
        .map_err(|_| invalid())
}

/// The full SID of the account this process runs as.
pub fn current_account() -> io::Result<String> {
    sid_text(&*current_process_sid()?)
}

/// The SID of the account named `name` on this computer, and whether it is a person's or a
/// program's own account rather than a group.
pub fn account_named(name: &str) -> io::Result<(String, bool)> {
    if name.is_empty() || name.len() > 256 || name.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // A container may not ask Windows for names. A service's SID follows from its name.
    if let Some(service) = name.strip_prefix(r"NT SERVICE\")
        && in_container()
    {
        return Ok((service_sid(service), true));
    }
    let (sid, _, kind) = LookupAccountName(None::<&str>, name)?;
    Ok((sid_text(&sid)?, kind == SidNameUse::SidTypeUser))
}

/// Whether programs of `account` can become an administrator's without asking anybody else, so
/// that no service account is out of their reach. Membership counts, also where User Account
/// Control holds it back until it is used: Windows elevates some of its own programs for a member
/// without a question, and does not call that a boundary. A container may not ask this:
/// [`door::administers`](super::door::administers) does it there.
pub fn administers(account: &str) -> io::Result<bool> {
    // Server operators change every service, backup operators read every file, and Hyper-V
    // administrators every disk.
    let powerful = [
        ADMINISTRATORS_SID,
        "S-1-5-32-549",
        "S-1-5-32-551",
        "S-1-5-32-578",
    ];
    let listed: String = powerful
        .iter()
        .map(|group| format!("(A;;{FILE_GENERIC_READ:#x};;;{group})"))
        .collect();
    let policy: LocalBox<windows_permissions::SecurityDescriptor> =
        format!("D:{listed}").parse()?;
    let account: LocalBox<Sid> = account.parse()?;
    let rights = policy
        .dacl()
        .ok_or_else(invalid)?
        .effective_rights(&Trustee::from(&*account))?;
    Ok(!rights.is_empty())
}

fn sid_of(authority: &str, digest: &[u8]) -> String {
    let (parts, _) = digest.as_chunks();
    parts.iter().fold(authority.to_owned(), |sid, part| {
        format!("{sid}-{}", u32::from_le_bytes(*part))
    })
}
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
/// The SID of the Windows service `name` and of its virtual account, as `sc showsid` says it.
fn service_sid(name: &str) -> String {
    sid_of("S-1-5-80", &Sha1::digest(utf16(&name.to_uppercase())))
}
/// The SID of the AppContainer `name`, as `DeriveAppContainerSidFromAppContainerName` says it.
pub fn container_sid(name: &str) -> String {
    sid_of(
        "S-1-15-2",
        &Sha256::digest(utf16(&name.to_lowercase()))[..28],
    )
}

/// An account of this installation whose programs run in an AppContainer.
struct Contained {
    account: String,
    container: String,
    /// What its pipes are named by is below this directory.
    directory: PathBuf,
}
static CONTAINED: Mutex<Vec<Contained>> = Mutex::new(Vec::new());

/// Tell this process that the programs of the account with the SID `account` run in the
/// AppContainer `name` and serve the paths below `directory`. The administrators' own installation
/// says so.
pub fn contained(account: &str, name: &str, directory: &Path) {
    let mut known = CONTAINED.lock().unwrap_or_else(PoisonError::into_inner);
    known.retain(|other| other.account != account);
    known.push(Contained {
        account: account.into(),
        container: container_sid(name),
        directory: directory.into(),
    });
}
fn container_of(account: &str) -> Option<String> {
    CONTAINED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|known| known.account == account)
        .map(|known| known.container.clone())
}
/// The container of the account `own`, which this process runs as, where a list has to name it.
fn own_container(own: &str) -> Option<String> {
    // A helper process that a service started knows only that it is in the same one.
    container_of(own).or_else(|| in_container().then(|| "S-1-15-2-1".into()))
}
fn is_container(sid: &Sid) -> bool {
    sid_text(sid).is_ok_and(|sid| sid.starts_with("S-1-15-2-"))
}

/// The number by which this process names the account with the SID `sid` in place of a Unix user
/// ID: zero for its own, and the same one at every call for another.
pub fn account_id(sid: &str) -> Result<u32, IpcError> {
    let sid: LocalBox<Sid> = sid.parse()?;
    if *sid == *current_process_sid()? {
        return Ok(super::current_user_id());
    }
    let sid = sid_text(&sid)?;
    if sid == ADMINISTRATORS_SID {
        return Ok(ADMINISTRATORS);
    }
    let mut accounts = ACCOUNTS.lock().unwrap_or_else(PoisonError::into_inner);
    let place = match accounts.iter().position(|known| *known == sid) {
        Some(place) => place,
        None => {
            accounts.push(sid);
            accounts.len() - 1
        }
    };
    u32::try_from(place + 1).map_err(|_| IpcError::Io(invalid()))
}

/// The full SID behind a number that [`account_id`] gave.
pub fn account_sid(id: u32) -> Result<String, IpcError> {
    if id == super::current_user_id() {
        return Ok(current_account()?);
    }
    if id == ADMINISTRATORS {
        return Ok(ADMINISTRATORS_SID.into());
    }
    let accounts = ACCOUNTS.lock().unwrap_or_else(PoisonError::into_inner);
    (id as usize)
        .checked_sub(1)
        .and_then(|place| accounts.get(place))
        .cloned()
        .ok_or(IpcError::CapabilityAbsent)
}

/// Socket-like writes never wait on a detached FlushFileBuffers call. The
/// enclosing protocol waits for the peer's response before declaring success.
pub struct LocalStream {
    pipe: PipeStream<Bytes, Bytes>,
    /// On the serving side of a pipe that admits another account: that account.
    admitted: Option<u32>,
}

impl AsyncRead for LocalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl Drop for LocalStream {
    fn drop(&mut self) {
        self.pipe.assume_flushed();
    }
}

pub(super) struct Listener {
    /// A pipe for each admitted account; `None` admits this process's own.
    pipes: Vec<(PipeListener<Bytes, Bytes>, Option<u32>)>,
    // A crash releases the path and removes the ready marker along with the handle.
    _path: File,
}

fn require_local_disk(path: &Path) -> Result<(), IpcError> {
    if !matches!(path.components().next(),Some(Component::Prefix(prefix)) if matches!(prefix.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)))
    {
        return Err(IpcError::InsecureSocketPath);
    }
    Ok(())
}

/// The one name of `directory`. A client may not look into the directory of another account's
/// service, which its server could: then what may be looked at is resolved and the rest stands as
/// it was named. Who serves the pipe is checked on the pipe itself ([`peer_credentials`]).
fn resolved(directory: &Path) -> io::Result<PathBuf> {
    match canonical(directory) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            match (directory.parent(), directory.file_name()) {
                (Some(parent), Some(leaf)) => Ok(resolved(parent)?.join(leaf)),
                _ => Ok(match directory.to_str() {
                    Some(root) if !root.starts_with(r"\\") => format!(r"\\?\{root}").into(),
                    _ => directory.into(),
                }),
            }
        }
        result => result,
    }
}

/// The part of a pipe's name that its path decides.
fn name(path: &Path, create_parent: bool) -> Result<String, IpcError> {
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(IpcError::InsecureSocketPath);
    }
    let path = std::path::absolute(path)?;
    require_local_disk(&path)?;
    // The marker is opened exclusively and may not exist yet. Resolve only its
    // directory so a junction or short path names the same pipe on both sides.
    let parent = path.parent().ok_or(IpcError::InsecureSocketPath)?;
    let leaf = path.file_name().ok_or(IpcError::InsecureSocketPath)?;
    if create_parent {
        std::fs::create_dir_all(parent)?;
    }
    let path = resolved(parent)?.join(leaf);
    require_local_disk(&path)?;
    let mut hash = Sha256::new();
    for unit in path.as_os_str().encode_wide() {
        let unit = if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
            unit - 32
        } else {
            unit
        };
        hash.update(unit.to_le_bytes());
    }
    Ok(format!(
        "ratatoskr-{}",
        data_encoding::HEXLOWER.encode(&hash.finalize())
    ))
}

/// Where this process makes pipes. In a container Windows allows no other place.
fn own_place() -> &'static str {
    if in_container() {
        r"\\.\pipe\LOCAL\"
    } else {
        r"\\.\pipe\"
    }
}
/// Where the pipe that `path` names may be, the likeliest first.
fn places(path: &Path) -> io::Result<Vec<String>> {
    let own = current_account()?;
    let path = std::path::absolute(path)?;
    let mut places = vec![own_place().to_owned()];
    let known = CONTAINED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(server) = known
        .iter()
        .find(|known| path.starts_with(&known.directory))
        && !(in_container() && server.account == own)
    {
        // Services run in session 0.
        places.insert(
            0,
            format!(
                r"\\.\pipe\Sessions\0\AppContainerNamedObjects\{}\",
                server.container
            ),
        );
    }
    if in_container() {
        places.push(r"\\.\pipe\".into());
    }
    Ok(places)
}

/// The pipe of the listener at `name` that admits the account `sid`.
fn name_for(name: &str, sid: &str) -> String {
    format!("{name}-{sid}")
}

/// Serve `path` to each of `accounts`, by a pipe of its own that Windows opens to nobody else.
pub(super) async fn bind(path: impl AsRef<Path>, accounts: &[u32]) -> Result<Listener, IpcError> {
    let path = path.as_ref();
    let name = format!("{}{}", own_place(), name(path, true)?);
    let own = current_account()?;
    let entry = |rights: &str, sid: Option<String>| {
        sid.map(|sid| format!("(A;;{rights};;;{sid})"))
            .unwrap_or_default()
    };
    let owner = format!("O:{own}D:P(A;;GA;;;{own})");
    let container = entry("GA", own_container(&own));
    // The supervisor and VM launcher can be above their clients' integrity level.
    let label = |contained: bool| if contained { "S:(ML;;NW;;;LW)" } else { "" };
    let mut policies = Vec::new();
    for (place, &account) in accounts.iter().enumerate() {
        if accounts[..place].contains(&account) {
            continue;
        }
        policies.push(if account == super::current_user_id() {
            (
                name.clone(),
                format!("{owner}{container}{}", label(!container.is_empty())),
                None,
            )
        } else {
            let sid = account_sid(account)?;
            let client = entry(&format!("{CLIENT_ACCESS:#x}"), container_of(&sid));
            let label = label(!container.is_empty() || !client.is_empty());
            (
                name_for(&name, &sid),
                format!("{owner}(A;;{CLIENT_ACCESS:#x};;;{sid}){container}{client}{label}"),
                Some(account),
            )
        });
    }
    let marker = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)?;
    let pipes = policies
        .into_iter()
        .map(|(name, policy, account)| {
            let policy = U16CString::from_str(policy).map_err(|_| invalid())?;
            let pipe = PipeListenerOptions::new()
                .path(name.as_str())
                .accept_remote(false)
                .security_descriptor(Some(SecurityDescriptor::deserialize(&policy)?))
                .create_tokio_duplex::<Bytes>()?;
            Ok((pipe, account))
        })
        .collect::<io::Result<_>>()?;
    Ok(Listener {
        pipes,
        _path: marker,
    })
}

pub(super) async fn accept(listener: &Listener) -> Result<LocalStream, IpcError> {
    // Accepting on one pipe can be dropped and begun again without losing a client.
    let mut waiting: Vec<_> = listener
        .pipes
        .iter()
        .map(|(pipe, account)| (Box::pin(pipe.accept()), *account))
        .collect();
    let (pipe, admitted) = std::future::poll_fn(|cx| {
        waiting
            .iter_mut()
            .find_map(|(accept, account)| match accept.as_mut().poll(cx) {
                Poll::Ready(accepted) => Some(Poll::Ready((accepted, *account))),
                Poll::Pending => None,
            })
            .unwrap_or(Poll::Pending)
    })
    .await;
    Ok(LocalStream {
        pipe: pipe?,
        admitted,
    })
}

fn open(name: &str, access: u32) -> io::Result<LocalStream> {
    let file = OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name)?;
    let pipe = PipeStream::try_from(OwnedHandle::from(file))
        .map_err(|e| e.cause.unwrap_or_else(invalid))?;
    Ok(LocalStream {
        pipe,
        admitted: None,
    })
}

/// The pipe that `path` names, wherever its server made it.
fn open_any(path: &Path, name: &str) -> io::Result<LocalStream> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for place in places(path)? {
        let name = format!("{place}{name}");
        match open_admitted(&name)
            .and_then(|found| found.map_or_else(|| open(&name, GENERIC_READ | GENERIC_WRITE), Ok))
        {
            Err(error) if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) => last = error,
            found => return found,
        }
    }
    Err(last)
}

/// The pipe at `name` that another account of an installation opened to this one, as an
/// administrator where this process is elevated. Pipe names are free for all, so one that
/// somebody else made in its place is passed over.
fn open_admitted(name: &str) -> io::Result<Option<LocalStream>> {
    // Nothing told this process of another account, so none can serve it.
    if ACCOUNTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_empty()
    {
        return Ok(None);
    }
    for sid in [ADMINISTRATORS_SID.to_owned(), current_account()?] {
        match open(&name_for(name, &sid), CLIENT_ACCESS) {
            Ok(stream) if peer_credentials(&stream).is_ok() => return Ok(Some(stream)),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                return Err(error);
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Open the transport only. Callers must check peer credentials before sending a token.
pub async fn connect_stream(path: impl AsRef<Path>) -> Result<LocalStream, IpcError> {
    rtk_crypto::log::observe(
        rtk_crypto::log::Step::Ipc,
        Some(super::HANDSHAKE_TIMEOUT),
        async {
            let name = name(path.as_ref(), false)?;
            tokio::time::timeout(super::HANDSHAKE_TIMEOUT, async {
                loop {
                    match open_any(path.as_ref(), &name) {
                        Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        opened => return Ok(opened?),
                    }
                }
            })
            .await
            .map_err(|_| IpcError::HandshakeTimedOut)?
        },
    )
    .await
}

/// Check this instance, without a second name lookup. A pipe within one account has that account
/// as its owner and names nobody else; a pipe between two is owned by its server and names the
/// two. Containers may follow: they only narrow what an account named before may do. The number returned is the other end's ([`account_id`]), never a truncated SID.
pub fn peer_credentials(stream: &LocalStream) -> Result<PeerCredentials, IpcError> {
    let refused = || io::Error::from(io::ErrorKind::PermissionDenied);
    let check = || -> io::Result<(u32, u32)> {
        let pid = stream.pipe.peer_process_id()?;
        // Windows let this client open the pipe that this process made for its account alone.
        if let Some(admitted) = stream.admitted {
            return Ok((admitted, pid));
        }
        let user = current_process_sid()?;
        let descriptor = GetSecurityInfo(
            &stream.pipe.as_handle(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner | SecurityInformation::Dacl,
        )?;
        let owner = descriptor.owner().ok_or_else(refused)?;
        let admitted = descriptor.dacl().ok_or_else(refused)?;
        let admits =
            |place: u32, sid: &Sid| admitted.get_ace(place).and_then(|ace| ace.sid()) == Some(sid);
        // The lists that this module writes name accounts first and then their containers.
        let accounts = (0..admitted.len())
            .take_while(|place| {
                !admitted
                    .get_ace(*place)
                    .and_then(|ace| ace.sid())
                    .is_some_and(is_container)
            })
            .count();
        for place in accounts as u32..admitted.len() {
            if !admitted
                .get_ace(place)
                .and_then(|ace| ace.sid())
                .is_some_and(is_container)
            {
                return Err(refused());
            }
        }
        if *owner == *user {
            return if accounts == 1 && admits(0, &user) {
                Ok((super::current_user_id(), pid))
            } else {
                Err(refused())
            };
        }
        let owner_text = sid_text(owner)?;
        let known = ACCOUNTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .position(|known| *known == owner_text)
            .ok_or_else(refused)?;
        let administrators: LocalBox<Sid> = ADMINISTRATORS_SID.parse()?;
        if accounts != 2 || !admits(0, owner) || !(admits(1, &user) || admits(1, &administrators)) {
            return Err(refused());
        }
        Ok((u32::try_from(known + 1).map_err(|_| invalid())?, pid))
    };
    let (uid, pid) = check().map_err(IpcError::PeerCredentials)?;
    Ok(PeerCredentials {
        uid,
        gid: 0,
        pid: Some(pid),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn an_account_keeps_its_number_and_a_group_of_administrators_has_its_own() {
        assert_eq!(
            account_id(&current_account().unwrap()).unwrap(),
            crate::current_user_id()
        );
        let other = account_id("S-1-5-80-1-2-3-4-5").unwrap();
        assert_ne!(other, crate::current_user_id());
        assert_eq!(account_id("S-1-5-80-1-2-3-4-5").unwrap(), other);
        assert_eq!(account_sid(other).unwrap(), "S-1-5-80-1-2-3-4-5");
        assert_eq!(account_id(ADMINISTRATORS_SID).unwrap(), ADMINISTRATORS);
        assert!(account_id("nobody").is_err());
    }

    /// The two names Microsoft's own systems carry: the installer of Windows modules, and the
    /// packaged browser.
    #[test]
    fn the_sids_of_services_and_containers_follow_from_their_names() {
        assert_eq!(
            service_sid("TrustedInstaller"),
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        );
        assert_eq!(
            container_sid("Microsoft.MicrosoftEdge_8wekyb3d8bbwe"),
            "S-1-15-2-3624051433-2125758914-1423191267-1740899205-1073925389-3782572162-737981194"
        );
    }

    #[test]
    fn a_contained_service_is_looked_for_in_its_container_first() {
        contained(
            "S-1-5-80-9-9-9-9-9",
            "Ratatoskr.test",
            Path::new(r"C:\ratatoskr-test"),
        );
        let found = places(Path::new(r"C:\ratatoskr-test\run\rtkd.sock")).unwrap();
        assert_eq!(
            found[0],
            format!(
                r"\\.\pipe\Sessions\0\AppContainerNamedObjects\{}\",
                container_sid("Ratatoskr.test")
            )
        );
        assert_eq!(found[1], r"\\.\pipe\");
        assert_eq!(
            places(Path::new(r"C:\elsewhere\rtkd.sock")).unwrap(),
            [r"\\.\pipe\"]
        );
    }

    #[tokio::test]
    async fn a_broader_pipe_acl_is_refused_before_token_transmission() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("other.sock");
        let name = format!("{}{}", own_place(), name(&path, false).unwrap());
        let sid = ConvertSidToStringSid(&current_process_sid().unwrap())
            .unwrap()
            .into_string()
            .unwrap();
        let policy =
            U16CString::from_str(format!("O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;WD)")).unwrap();
        let listener = PipeListenerOptions::new()
            .path(name.as_str())
            .security_descriptor(Some(SecurityDescriptor::deserialize(&policy).unwrap()))
            .accept_remote(false)
            .create_tokio_duplex::<Bytes>()
            .unwrap();
        let mut rng = <rand_chacha::ChaCha20Rng as rand_core::SeedableRng>::from_seed([1; 32]);
        let token = crate::TokenRegistry::new().mint(&mut rng).unwrap();
        let server = async {
            if let Ok(mut conn) = listener.accept().await {
                let mut byte = [0; 1];
                assert!(!matches!(conn.read(&mut byte).await, Ok(1)));
            }
        };
        let ((), result) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(server, crate::connect_local(path, &token))
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(IpcError::PeerCredentials(_))));
    }
}
