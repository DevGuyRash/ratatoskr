//! Free ports are distinct within the process and bindable.

use std::collections::BTreeSet;
use std::net::TcpListener;

use rtk_testkit::free_port;

#[test]
fn ports_are_distinct_and_bindable() {
    let ports: Vec<u16> = (0..64).map(|_| free_port()).collect();

    assert_eq!(ports.iter().collect::<BTreeSet<_>>().len(), ports.len());
    for port in ports {
        TcpListener::bind(("127.0.0.1", port)).expect("port is free");
    }
}

#[test]
fn concurrent_callers_never_share_a_port() {
    let threads: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(|| (0..16).map(|_| free_port()).collect::<Vec<_>>()))
        .collect();
    let ports: Vec<u16> = threads
        .into_iter()
        .flat_map(|t| t.join().expect("thread"))
        .collect();

    assert_eq!(ports.iter().collect::<BTreeSet<_>>().len(), ports.len());
}
