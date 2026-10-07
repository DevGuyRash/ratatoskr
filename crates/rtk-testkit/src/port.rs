//! Free loopback TCP ports for servers that must be told their port up front.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Mutex, PoisonError};

/// Returns a loopback TCP port that is free now and has not been returned before in this
/// process.
///
/// The port is found by binding `127.0.0.1:0` and releasing it, so another process can still
/// take it before the caller binds; prefer binding port 0 directly where the server allows it.
///
/// # Panics
///
/// Panics when no loopback socket can be bound.
pub fn free_port() -> u16 {
    static HANDED_OUT: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

    for _ in 0..1000 {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .unwrap_or_else(|e| panic!("cannot bind a loopback port: {e}"))
            .port();
        if HANDED_OUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(port)
        {
            return port;
        }
    }
    panic!("no unused loopback port found after 1000 attempts");
}
