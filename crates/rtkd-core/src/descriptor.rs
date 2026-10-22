//! Transfer one descriptor between trusted local processes, without raw-FD ownership: the
//! namespace-bound proxy listener, and the confined tool's output socket, which only the
//! custodian's session reads (§17.5: the endpoint never receives a secret value).
use crate::{Error, Result};
#[cfg(feature = "egress-proxy")]
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
#[cfg(feature = "egress-proxy")]
use std::io::IoSliceMut;
#[cfg(feature = "egress-proxy")]
use std::os::fd::OwnedFd;
use std::{
    io::IoSlice,
    mem::MaybeUninit,
    net::TcpListener,
    os::fd::{AsFd, BorrowedFd},
};

const LISTENER: u8 = b'L';
#[cfg(feature = "egress-proxy")]
const OUTPUT: u8 = b'O';

fn send_fd(socket: impl AsFd, descriptor: BorrowedFd<'_>, tag: u8) -> Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [descriptor];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(Error::malformed("descriptor bounds"));
    }
    let sent = rustix::net::sendmsg(
        socket,
        &[IoSlice::new(&[tag])],
        &mut control,
        SendFlags::NOSIGNAL,
    )
    .map_err(|_| Error::malformed("descriptor send"))?;
    if sent != 1 {
        return Err(Error::malformed("descriptor send"));
    }
    Ok(())
}

#[cfg(feature = "egress-proxy")]
fn receive_fd(socket: impl AsFd, tag: u8) -> Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut received_tag = [0];
    let received = rustix::net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut received_tag)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|_| Error::malformed("descriptor receive"))?;
    if received.bytes != 1
        || received.flags.contains(rustix::net::ReturnFlags::CTRUNC)
        || received_tag != [tag]
    {
        return Err(Error::malformed("descriptor bounds"));
    }
    let mut descriptor = None;
    for message in control.drain() {
        let RecvAncillaryMessage::ScmRights(fds) = message else {
            return Err(Error::malformed("descriptor type"));
        };
        for fd in fds {
            if descriptor.replace(fd).is_some() {
                return Err(Error::malformed("multiple descriptors"));
            }
        }
    }
    descriptor.ok_or_else(|| Error::malformed("missing descriptor"))
}

pub(crate) fn send(socket: impl AsFd, listener: &TcpListener) -> Result<()> {
    send_fd(socket, listener.as_fd(), LISTENER)
}

#[cfg(feature = "egress-proxy")]
pub(crate) fn receive(socket: impl AsFd) -> Result<TcpListener> {
    let listener = TcpListener::from(receive_fd(socket, LISTENER)?);
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::denied("proxy listener must be loopback"));
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Hand the confined tool's output socket to the custodian's pass-through session.
#[cfg(feature = "egress-proxy")]
pub(crate) fn send_output(
    socket: impl AsFd,
    output: &std::os::unix::net::UnixStream,
) -> Result<()> {
    send_fd(socket, output.as_fd(), OUTPUT)
}

/// Receive the confined tool's output socket in the custodian's pass-through session.
#[cfg(feature = "egress-proxy")]
pub(crate) fn receive_output(socket: impl AsFd) -> Result<std::os::unix::net::UnixStream> {
    let output = std::os::unix::net::UnixStream::from(receive_fd(socket, OUTPUT)?);
    output.set_nonblocking(true)?;
    Ok(output)
}
