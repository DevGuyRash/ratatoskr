//! A forwarder that somebody runs for the calls of others (PRD §6.14), on loopback, through the
//! commands its operator types.
#![allow(dead_code)]
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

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
        // Free at this moment, and nobody else asks for a certain one.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port()
            .to_string();
        let mut init = vec!["init", state, "--address", "127.0.0.1", "--port", &port];
        init.extend(media_ports.into_iter().flat_map(|p| ["--media-ports", p]));
        operator(program, &init).unwrap();
        let process = Command::new(program)
            .args(["serve", state])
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
        use std::io::Write;
        let line = self.command("grant", name).unwrap();
        let path = self.directory.path().join(format!("{name}.access"));
        let mut file = rtk_crypto::private_fs::create(&path).unwrap();
        file.write_all(line.as_bytes()).unwrap();
        path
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
