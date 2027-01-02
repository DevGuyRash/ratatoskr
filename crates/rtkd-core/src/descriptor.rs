//! Transfer one descriptor between trusted local processes, without raw-FD ownership: the
//! namespace-bound proxy listener, and the confined tool's output socket, which only the
//! custodian's session reads (§17.5: the endpoint never receives a secret value).
#[cfg(target_os = "linux")]
use crate::{Error, Result};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use std::{
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

#[cfg(target_os = "linux")]
use std::net::TcpListener;

#[cfg(target_os = "linux")]
const LISTENER: u8 = b'L';
#[cfg(all(target_os = "linux", feature = "egress-proxy"))]
const OUTPUT: u8 = b'O';

/// Send one descriptor and what it is, in one byte.
pub(crate) fn send_tagged(
    socket: impl AsFd,
    descriptor: BorrowedFd<'_>,
    tag: u8,
) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [descriptor];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let sent = rustix::net::sendmsg(
        socket,
        &[IoSlice::new(&[tag])],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    if sent != 1 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

/// Receive one descriptor that was sent as `tag`. `UnexpectedEof` says that the other end is gone.
pub(crate) fn receive_tagged(socket: impl AsFd, tag: u8) -> io::Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut received_tag = [0];
    let received = rustix::net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut received_tag)],
        &mut control,
        // Elsewhere the descriptor is closed for new programs right after it came.
        #[cfg(target_os = "linux")]
        RecvFlags::CMSG_CLOEXEC,
        #[cfg(not(target_os = "linux"))]
        RecvFlags::empty(),
    )?;
    if received.bytes == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let wrong = || io::Error::from(io::ErrorKind::InvalidData);
    let mut descriptor = None;
    for message in control.drain() {
        let RecvAncillaryMessage::ScmRights(fds) = message else {
            return Err(wrong());
        };
        for fd in fds {
            #[cfg(not(target_os = "linux"))]
            rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
            if descriptor.replace(fd).is_some() {
                return Err(wrong());
            }
        }
    }
    if received.flags.contains(rustix::net::ReturnFlags::CTRUNC) || received_tag != [tag] {
        return Err(wrong());
    }
    descriptor.ok_or_else(wrong)
}

#[cfg(target_os = "linux")]
pub(crate) fn send(socket: impl AsFd, listener: &TcpListener) -> Result<()> {
    Ok(send_tagged(socket, listener.as_fd(), LISTENER)?)
}

#[cfg(target_os = "linux")]
/// Receive the loopback listener a confined program's launcher made in the program's own network
/// namespace.
pub(crate) fn receive(socket: impl AsFd) -> Result<TcpListener> {
    let listener = TcpListener::from(receive_tagged(socket, LISTENER)?);
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::denied("proxy listener must be loopback"));
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Hand the confined tool's output socket to the custodian's pass-through session.
#[cfg(all(target_os = "linux", feature = "egress-proxy"))]
pub(crate) fn send_output(
    socket: impl AsFd,
    output: &std::os::unix::net::UnixStream,
) -> Result<()> {
    Ok(send_tagged(socket, output.as_fd(), OUTPUT)?)
}

/// Receive the confined tool's output socket in the custodian's pass-through session.
#[cfg(all(target_os = "linux", feature = "egress-proxy"))]
pub(crate) fn receive_output(socket: impl AsFd) -> Result<std::os::unix::net::UnixStream> {
    let output = std::os::unix::net::UnixStream::from(receive_tagged(socket, OUTPUT)?);
    output.set_nonblocking(true)?;
    Ok(output)
}
