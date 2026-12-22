//! Real-process port isolation for PRD §21.4: pending servers must not share leases.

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

#[cfg(target_os = "linux")]
#[test]
fn server_ports_avoid_linux_client_ports_when_available() {
    let port = free_port();
    TcpListener::bind(("127.0.0.1", port)).expect("port is usable even with fallback allocation");
    let Ok(range) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") else {
        return;
    };
    let Ok(bounds) = range
        .split_whitespace()
        .map(str::parse::<u16>)
        .collect::<Result<Vec<_>, _>>()
    else {
        return;
    };
    // A host can put every server candidate in its client range. Allocation must still work
    // there, but avoiding that range is impossible. Malformed bounds also use the fallback.
    if let [first, last] = bounds.as_slice()
        && first <= last
        && (*first > 10_000 || *last < u16::MAX)
    {
        assert!(!(*first..=*last).contains(&port));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn pending_server_ports_are_distinct_across_processes() {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    // A test failure must not leave children waiting for the parent to release their leases.
    struct Probe(Child);
    impl Drop for Probe {
        fn drop(&mut self) {
            drop(self.0.stdin.take());
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut children = Vec::new();
    let mut tempdirs = Vec::new();
    // Across five independent lease directories, 1280 random choices would collide about
    // 24 times in the usual Linux server range. A TMPDIR-keyed regression cannot hide behind
    // the sparse 160-port sample this test originally used.
    let mut ports: Vec<_> = (0..256).map(|_| free_port()).collect();
    for _ in 0..4 {
        let tempdir = tempfile::tempdir().unwrap();
        let mut child = Probe(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "lease_probe",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("TMPDIR", tempdir.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut output = BufReader::new(child.0.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "probe exited before leasing ports"
            );
            if let Some(values) = line.trim().strip_prefix("leased:") {
                let values: Vec<u16> = values
                    .split(',')
                    .map(|port| port.parse().unwrap())
                    .collect();
                assert_eq!(values.len(), 256);
                ports.extend(values);
                break;
            }
        }
        children.push((child, output));
        tempdirs.push(tempdir);
    }
    // Every child is still alive and none of its future servers is listening yet.
    assert_eq!(ports.iter().collect::<BTreeSet<_>>().len(), ports.len());
    if let Ok(range) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        && let Ok(bounds) = range
            .split_whitespace()
            .map(str::parse::<u16>)
            .collect::<Result<Vec<_>, _>>()
        && let [first, last] = bounds.as_slice()
        && first <= last
    {
        let eligible =
            (u32::from(first.saturating_sub(10_000)) + u32::from(u16::MAX - last)).min(55_536);
        // With at least 8192 eligible ports, a 512-port window has at most 1/16 of them.
        // Allow a quarter of the 1280 samples there: ample margin for real random draws, but
        // starting inside the client range and skipping forward clumps about half the draws
        // at this boundary on a host with the usual 32768..60999 client range.
        if eligible >= 8192 {
            let start = if *last == u16::MAX {
                10_000
            } else {
                u32::from(*last) + 1
            };
            let clumped = ports
                .iter()
                .filter(|&&port| (start..start + 512).contains(&u32::from(port)))
                .count();
            assert!(
                clumped < ports.len() / 4,
                "allocations clumped at the client-range boundary: {clumped}/{}",
                ports.len()
            );
        }
    }
    for (mut child, _output) in children {
        drop(child.0.stdin.take());
        assert!(child.0.wait().unwrap().success());
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires unprivileged user/mount namespaces and the mount utility"]
fn an_untrusted_lease_directory_falls_back_with_a_diagnostic() {
    // Keep the shared host coordination directory untouched, including during mutation runs.
    // unshare must create both namespaces successfully before the isolated /tmp is mounted.
    let output = std::process::Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
            "sh",
            "-ec",
            r#"mount -t tmpfs tmpfs /tmp
mkdir /tmp/lease-target
ln -s /tmp/lease-target "/tmp/rtk-testkit-port-leases-$(id -u)"
"$1" --exact lease_probe --ignored --nocapture"#,
            "lease-directory-probe",
        ])
        .arg(std::env::current_exe().unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("leased:"),
        "the public allocator still returns usable ports"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("port leases unavailable"),
        "an untrusted lease directory must visibly degrade: {output:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by pending_server_ports_are_distinct_across_processes"]
fn lease_probe() {
    use std::io::{Read, Write};
    let ports: Vec<_> = (0..256).map(|_| free_port().to_string()).collect();
    // Serial libtest leaves the test name on the current line.
    println!("\nleased:{}", ports.join(","));
    std::io::stdout().flush().unwrap();
    let _ = std::io::stdin().read(&mut [0]);
}
