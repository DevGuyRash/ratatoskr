//! Transfer one namespace-bound listener between trusted local processes, without raw-FD ownership.
use crate::{Error, Result};
#[cfg(feature = "egress-proxy")]
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
#[cfg(feature = "egress-proxy")]
use std::io::IoSliceMut;
use std::{io::IoSlice, mem::MaybeUninit, net::TcpListener, os::fd::AsFd};

pub(crate) fn send(socket: impl AsFd, listener: &TcpListener) -> Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [listener.as_fd()];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(Error::malformed("listener descriptor bounds"));
    }
    let sent = rustix::net::sendmsg(
        socket,
        &[IoSlice::new(b"L")],
        &mut control,
        SendFlags::NOSIGNAL,
    )
    .map_err(|_| Error::malformed("listener descriptor send"))?;
    if sent != 1 {
        return Err(Error::malformed("listener descriptor send"));
    }
    Ok(())
}

#[cfg(feature = "egress-proxy")]
pub(crate) fn receive(socket: impl AsFd) -> Result<TcpListener> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut tag = [0];
    let received = rustix::net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut tag)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|_| Error::malformed("listener descriptor receive"))?;
    if received.bytes != 1
        || received.flags.contains(rustix::net::ReturnFlags::CTRUNC)
        || tag != *b"L"
    {
        return Err(Error::malformed("listener descriptor bounds"));
    }
    let mut descriptor = None;
    for message in control.drain() {
        let RecvAncillaryMessage::ScmRights(fds) = message else {
            return Err(Error::malformed("listener descriptor type"));
        };
        for fd in fds {
            if descriptor.replace(fd).is_some() {
                return Err(Error::malformed("multiple listener descriptors"));
            }
        }
    }
    let listener = TcpListener::from(
        descriptor.ok_or_else(|| Error::malformed("missing listener descriptor"))?,
    );
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::denied("proxy listener must be loopback"));
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}
