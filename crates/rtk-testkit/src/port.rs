//! Free loopback TCP ports for servers that must be told their port up front.

#[cfg(not(target_os = "linux"))]
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Mutex, PoisonError};

/// Returns a loopback TCP port that is free now and has not been returned before in this
/// process.
///
/// On Linux, ports are chosen outside the kernel's automatic client-port range and leased
/// between test processes using file locks, held until process exit. A connecting client or
/// another testkit allocator therefore cannot claim a pending server port. The lock files are
/// reusable coordination state under the system temporary directory; their contents are empty.
/// Other platforms bind port 0 and release it, with only process-local uniqueness.
///
/// This is a cooperative allocation, not a bound TCP listener: an unrelated program explicitly
/// binding the returned address can still claim it. Prefer binding port 0 directly when possible.
///
/// # Panics
///
/// Panics when no loopback socket can be bound.
pub fn free_port() -> u16 {
    #[cfg(target_os = "linux")]
    {
        leased_port()
    }
    #[cfg(not(target_os = "linux"))]
    {
        unleased_port()
    }
}

#[cfg(not(target_os = "linux"))]
fn unleased_port() -> u16 {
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

/// Linux subprocess fixtures cannot inherit a listener, so lease a server port outside the
/// automatic client-port range. Keep the lease through restarts as well as initial startup.
#[cfg(target_os = "linux")]
fn leased_port() -> u16 {
    use std::collections::BTreeMap;
    use std::fs::{File, OpenOptions, TryLockError};
    static LEASES: Mutex<BTreeMap<u16, File>> = Mutex::new(BTreeMap::new());

    let mut leases = LEASES.lock().unwrap_or_else(PoisonError::into_inner);
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .expect("read Linux automatic client-port range");
    let bounds: Vec<u16> = range
        .split_whitespace()
        .map(|value| value.parse().expect("port bound"))
        .collect();
    let [first, last] = bounds.as_slice() else {
        panic!("invalid Linux client-port range")
    };
    let directory = std::env::temp_dir().join("rtk-testkit-port-leases");
    std::fs::create_dir_all(&directory).expect("create test port lease directory");
    for port in 10_000..=u16::MAX {
        if (*first..=*last).contains(&port) || leases.contains_key(&port) {
            continue;
        }
        let lease = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join(port.to_string()))
            .expect("open test port lease");
        match lease.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => continue,
            Err(TryLockError::Error(error)) => panic!("lock test port {port}: {error}"),
        }
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            leases.insert(port, lease);
            return port;
        }
    }
    panic!("no unused loopback server port outside the client-port range");
}
