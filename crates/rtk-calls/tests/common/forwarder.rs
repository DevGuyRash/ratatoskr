//! A forwarder that somebody runs for the calls of others (PRD §6.14), on loopback, through the
//! commands its operator types.
#![allow(dead_code)]
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

/// Whom the members of a call read as the one who forwards it.
pub const OPERATOR: &str = "Forwarding Friends";

/// Run a command of `program` and return what it printed, or what it complained of.
pub fn operator(program: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program).args(args).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    if output.status.success() {
        Ok(text(output.stdout))
    } else {
        Err(text(output.stderr))
    }
}

/// A port that is free at this moment, and nobody else asks for a certain one.
fn free_port() -> String {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port()
        .to_string()
}
fn keep(directory: &Path, name: &str, line: &str) -> PathBuf {
    use std::io::Write;
    let path = directory.join(format!("{name}.access"));
    let mut file = rtk_crypto::private_fs::create(&path).unwrap();
    file.write_all(line.as_bytes()).unwrap();
    path
}

pub struct Service {
    program: PathBuf,
    process: Child,
    pub directory: tempfile::TempDir,
}
impl Service {
    pub fn start(program: &Path, media_ports: Option<&str>) -> Self {
        let directory = rtk_testkit::private_tempdir().unwrap();
        let state = directory.path().join("forwarder");
        let state = state.to_str().unwrap();
        let port = free_port();
        let mut init = vec!["init", state, "--operator", OPERATOR];
        init.extend(["--address", "127.0.0.1", "--port", &port]);
        init.extend(media_ports.into_iter().flat_map(|p| ["--media-ports", p]));
        operator(program, &init).unwrap();
        Self::serve(program, directory)
    }
    /// One that names another address for its calls than the one it gave access to, and that
    /// access.
    pub fn elsewhere(program: &Path) -> (Self, PathBuf) {
        let directory = rtk_testkit::private_tempdir().unwrap();
        let port = free_port();
        let [state, other] = ["forwarder", "other"].map(|name| directory.path().join(name));
        for (state, address) in [(&state, "127.0.0.2"), (&other, "127.0.0.1")] {
            let mut init = vec!["init", state.to_str().unwrap(), "--operator", OPERATOR];
            init.extend(["--address", address, "--bind", "0.0.0.0", "--port", &port]);
            operator(program, &init).unwrap();
        }
        let line = operator(program, &["grant", state.to_str().unwrap(), "alice"]).unwrap();
        let access = keep(directory.path(), "alice", &line);
        std::fs::rename(other.join("forwarder.rce"), state.join("forwarder.rce")).unwrap();
        (Self::serve(program, directory), access)
    }
    fn serve(program: &Path, directory: tempfile::TempDir) -> Self {
        let process = Command::new(program)
            .arg("serve")
            .arg(directory.path().join("forwarder"))
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            program: program.to_owned(),
            process,
            directory,
        }
    }
    /// `rtk-forwarder COMMAND DIR NAME`
    pub fn command(&self, command: &str, name: &str) -> Result<String, String> {
        let state = self.directory.path().join("forwarder");
        operator(&self.program, &[command, state.to_str().unwrap(), name])
    }
    /// The file in which the person called `name` keeps the access they were given.
    pub fn grant(&self, name: &str) -> PathBuf {
        let line = self.command("grant", name).unwrap();
        keep(self.directory.path(), name, &line)
    }
    /// Its operator ends it.
    pub fn end(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.end();
    }
}
