//! The recovery client a person drives in their terminal, on the shipped `rtkd` (PRD §4.6).
#![allow(dead_code)]
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};

/// `rtkd recovery` as a person drives it: one line in, one line out.
pub struct Client {
    child: std::process::Child,
    input: ChildStdin,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}
impl Client {
    pub fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            lines: BufReader::new(child.stdout.take().unwrap()).lines(),
            child,
        }
    }
    /// The person typed `code`: the code that takes its place, once they wrote that down and
    /// confirmed, and then what goes back to the daemon.
    pub fn spend(&mut self, code: &str) -> (Value, Value) {
        self.say(code);
        self.writes_down()
    }
    /// The same where the person did not have to type a code.
    pub fn writes_down(&mut self) -> (Value, Value) {
        let sheet = self.next();
        let confirm = self.next();
        self.say(&format!("CONFIRM {}", confirm["code"].as_str().unwrap()));
        let proof = self.next();
        self.finished();
        (sheet, proof)
    }
    /// The recovery client on a machine that holds nothing of the principal.
    pub fn bare(rtkd: &std::path::Path) -> Self {
        let mut command = Command::new(rtkd);
        command.args(["recovery", "use"]).env_clear();
        Self::start(command)
    }
    pub fn say(&mut self, line: &str) {
        writeln!(self.input, "{line}").unwrap();
    }
    pub fn next(&mut self) -> Value {
        match self.lines.next() {
            Some(line) => serde_json::from_str(&line.unwrap()).unwrap(),
            None => panic!("the client ended: {}", self.refusal()),
        }
    }
    /// It ended, and it did what was asked.
    pub fn finished(&mut self) {
        assert!(self.child.wait().unwrap().success());
    }
    /// What it said when it ended without an answer.
    pub fn refusal(&mut self) -> String {
        use std::io::Read;
        let mut said = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut said)
            .unwrap();
        assert!(!self.child.wait().unwrap().success());
        said
    }
}
