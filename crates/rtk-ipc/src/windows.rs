//! PRD §§4.9 and 17.5. Per-user, local-only Windows named pipes.
//! Windows checks the connecting token against the pipe's DACL. Before
//! sending private frames we also check the owner and ACL on the open pipe.
use super::{IpcError, PeerCredentials};
use interprocess::os::windows::{
    named_pipe::{
        PipeListenerOptions,
        pipe_mode::Bytes,
        tokio::{PipeListener, PipeStream},
    },
    security_descriptor::SecurityDescriptor,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsHandle, OwnedHandle},
    },
    path::{Component, Path, Prefix},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use widestring::U16CString;
use windows_permissions::{
    constants::{SeObjectType, SecurityInformation},
    utilities::current_process_sid,
    wrappers::{ConvertSidToStringSid, GetSecurityInfo},
};
use windows_sys::Win32::{
    Foundation::ERROR_PIPE_BUSY,
    Storage::FileSystem::{
        FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION,
    },
};

/// Socket-like writes never wait on a detached FlushFileBuffers call. The
/// enclosing protocol waits for the peer's response before declaring success.
pub struct LocalStream(PipeStream<Bytes, Bytes>);

impl AsyncRead for LocalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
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
        self.0.assume_flushed();
    }
}

pub(super) struct Listener {
    pipe: PipeListener<Bytes, Bytes>,
    // A crash releases the path and removes the ready marker along with the handle.
    _path: File,
}

fn name(path: &Path) -> Result<String, IpcError> {
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(IpcError::InsecureSocketPath);
    }
    let path = std::path::absolute(path)?;
    if !matches!(path.components().next(),Some(Component::Prefix(prefix)) if matches!(prefix.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)))
    {
        return Err(IpcError::InsecureSocketPath);
    }
    let mut units = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let verbatim = [92, 92, 63, 92];
    if units.starts_with(&verbatim) {
        units.drain(..4);
    }
    let mut hash = Sha256::new();
    for unit in units {
        let unit = if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
            unit - 32
        } else {
            unit
        };
        hash.update(unit.to_le_bytes());
    }
    Ok(format!(
        r"\\.\pipe\ratatoskr-{}",
        data_encoding::HEXLOWER.encode(&hash.finalize())
    ))
}

pub(super) async fn bind(path: impl AsRef<Path>, expected_uid: u32) -> Result<Listener, IpcError> {
    if expected_uid != super::current_user_id() {
        return Err(IpcError::CapabilityAbsent);
    }
    let path = path.as_ref();
    let name = name(path)?;
    let sid = ConvertSidToStringSid(&*current_process_sid()?)?
        .into_string()
        .map_err(|_| IpcError::Io(io::ErrorKind::InvalidData.into()))?;
    let sddl = U16CString::from_str(format!("O:{sid}D:P(A;;GA;;;{sid})"))
        .map_err(|_| IpcError::Io(io::ErrorKind::InvalidData.into()))?;
    let descriptor = SecurityDescriptor::deserialize(&sddl)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let marker = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)?;
    let pipe = PipeListenerOptions::new()
        .path(name.as_str())
        .accept_remote(false)
        .security_descriptor(Some(descriptor))
        .create_tokio_duplex::<Bytes>()?;
    Ok(Listener {
        pipe,
        _path: marker,
    })
}

pub(super) async fn accept(listener: &Listener) -> Result<LocalStream, IpcError> {
    Ok(LocalStream(listener.pipe.accept().await?))
}

/// Open the transport only. Callers must check peer credentials before sending a token.
pub async fn connect_stream(path: impl AsRef<Path>) -> Result<LocalStream, IpcError> {
    let name = name(path.as_ref())?;
    tokio::time::timeout(super::HANDSHAKE_TIMEOUT, async {
        loop {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OVERLAPPED)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&name)
            {
                Ok(file) => {
                    return PipeStream::try_from(OwnedHandle::from(file))
                        .map(LocalStream)
                        .map_err(|e| {
                            IpcError::Io(
                                e.cause.unwrap_or_else(|| io::ErrorKind::InvalidData.into()),
                            )
                        });
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await
    .map_err(|_| IpcError::HandshakeTimedOut)?
}

/// Check this instance, without a second name lookup. The listener restricts
/// both ends to the full SID of the current user. Zero is a local selector,
/// never a truncated SID or a claim about Windows administrator privileges.
pub fn peer_credentials(stream: &LocalStream) -> Result<PeerCredentials, IpcError> {
    let check = || -> io::Result<u32> {
        let user = current_process_sid()?;
        let descriptor = GetSecurityInfo(
            &stream.0.as_handle(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner | SecurityInformation::Dacl,
        )?;
        let valid = descriptor.owner() == Some(&*user)
            && descriptor.dacl().is_some_and(|dacl| {
                dacl.len() == 1 && dacl.get_ace(0).and_then(|ace| ace.sid()) == Some(&*user)
            });
        if !valid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.0.peer_process_id()
    };
    let pid = check().map_err(IpcError::PeerCredentials)?;
    Ok(PeerCredentials {
        uid: super::current_user_id(),
        gid: 0,
        pid: Some(pid),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn a_broader_pipe_acl_is_refused_before_token_transmission() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("other.sock");
        let name = name(&path).unwrap();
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
