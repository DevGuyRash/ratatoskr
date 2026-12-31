//! Stock GnuPG as an independent peer (PRD §21.4), with a key ring of its own.
use std::io::Write;
use std::process::{Command, Stdio};

pub struct Peer {
    home: tempfile::TempDir,
    pub certificate: String,
    /// Fingerprints of the primary key, which signs, and of the encryption subkey.
    pub primary: Vec<u8>,
    pub encryption: Vec<u8>,
}

impl Peer {
    pub fn new(address: &str) -> Self {
        let mut peer = Self {
            home: tempfile::tempdir().unwrap(),
            certificate: String::new(),
            primary: Vec::new(),
            encryption: Vec::new(),
        };
        peer.run(
            &["--quick-gen-key", address, "ed25519", "sign,cert", "never"],
            b"",
        );
        peer.primary = peer.fingerprints().remove(0);
        let primary = data_encoding::HEXUPPER.encode(&peer.primary);
        peer.run(
            &["--quick-add-key", &primary, "cv25519", "encr", "never"],
            b"",
        );
        peer.encryption = peer.fingerprints().remove(1);
        peer.certificate = String::from_utf8(peer.run(&["--armor", "--export"], b"")).unwrap();
        peer
    }

    fn fingerprints(&self) -> Vec<Vec<u8>> {
        String::from_utf8(self.run(&["--with-colons", "--list-keys"], b""))
            .unwrap()
            .lines()
            .filter_map(|line| {
                line.strip_prefix("fpr:")?
                    .split(':')
                    .find(|f| !f.is_empty())
            })
            .map(|text| data_encoding::HEXUPPER.decode(text.as_bytes()).unwrap())
            .collect()
    }

    /// What `gpg` with these arguments writes when it reads `input`.
    pub fn run(&self, arguments: &[&str], input: &[u8]) -> Vec<u8> {
        let mut child = Command::new("gpg")
            .env("GNUPGHOME", self.home.path())
            .args(["--batch", "--yes", "--quiet", "--pinentry-mode", "loopback"])
            .args(["--passphrase", ""])
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("GnuPG is required for interoperability");
        // It answers only after it has read everything.
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "gpg {arguments:?}");
        output.stdout
    }
}

impl Drop for Peer {
    /// The agent that `gpg` started for this key ring would outlive the test.
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .env("GNUPGHOME", self.home.path())
            .args(["--kill", "all"])
            .status();
    }
}
