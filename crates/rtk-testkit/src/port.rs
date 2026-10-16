//! Free loopback TCP ports for real-process fixtures (PRD §21.4).

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Mutex, PoisonError};

/// Returns a loopback TCP port that is free now and has not been returned before in this
/// process.
///
/// On Linux, allocation first tries ports outside the kernel's automatic client-port range,
/// with file-lock leases held until process exit. The empty lock files live in a per-user
/// directory under `/tmp`, independent of `TMPDIR`. A lease prevents another allocator using
/// that directory from claiming the port, and the excluded range prevents automatic client
/// binds from claiming it. If the range or lease directory is unavailable, or no candidate can
/// be leased, allocation falls back to binding port 0 and releasing it, with only process-local
/// uniqueness. Other platforms always use that fallback.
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
        leased_port().unwrap_or_else(|| {
            eprintln!(
                "rtk-testkit: port leases unavailable; using process-local allocation in the client-port range"
            );
            unleased_port()
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        unleased_port()
    }
}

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
fn leased_port() -> Option<u16> {
    use rand_core::{OsRng, RngCore};
    use std::collections::BTreeMap;
    use std::fs::{File, OpenOptions, TryLockError};
    use std::os::unix::fs::MetadataExt;

    static LEASES: Mutex<BTreeMap<u16, File>> = Mutex::new(BTreeMap::new());

    let mut leases = LEASES.lock().unwrap_or_else(PoisonError::into_inner);
    let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()?;
    let mut bounds = range.split_whitespace();
    let first = bounds.next()?.parse::<u16>().ok()?;
    let last = bounds.next()?.parse::<u16>().ok()?;
    if bounds.next().is_some() || first > last {
        return None;
    }

    // Randomize among eligible server ports. Starting inside the excluded client range and
    // skipping forward would concentrate allocations at the first port after that range.
    let candidates: Vec<u16> = (10_000..=u16::MAX)
        .filter(|port| !(first..=last).contains(port))
        .collect();
    let span = candidates.len() as u32;
    if span == 0 {
        return None;
    }

    // Do not key coordination to TMPDIR: concurrent test runners commonly use distinct
    // temporary roots while sharing the loopback network namespace.
    let uid = std::fs::metadata("/proc/self").ok()?.uid();
    let directory = std::path::Path::new("/tmp").join(format!("rtk-testkit-port-leases-{uid}"));
    std::fs::create_dir_all(&directory).ok()?;
    let metadata = std::fs::symlink_metadata(&directory).ok()?;
    if !metadata.is_dir() || metadata.uid() != uid {
        return None;
    }

    let mut rng = OsRng;
    let mut random = [0u8; 4];
    let offset = if rng.try_fill_bytes(&mut random).is_ok() {
        u32::from_ne_bytes(random)
    } else {
        std::process::id()
    } % span;
    for step in 0..span {
        let port = candidates[((offset + step) % span) as usize];
        if leases.contains_key(&port) {
            continue;
        }
        let lease = match OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join(port.to_string()))
        {
            Ok(lease) => lease,
            Err(_) => continue,
        };
        match lease.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => continue,
            Err(TryLockError::Error(_)) => continue,
        }
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            leases.insert(port, lease);
            return Some(port);
        }
    }
    None
}
