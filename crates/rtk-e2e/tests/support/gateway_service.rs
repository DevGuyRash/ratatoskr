//! A gateway as its operator runs it: the shipped `rtk-gateway`, a configuration file of paths and
//! names, and what the organization handed out. Nothing is written into its state directory.
use crate::support::{EvidenceCase, released_binary};
use rtk_types::{PrincipalId, RequestId, SpaceId};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

/// How long a gateway may take to reach its broker and serve, on a machine that is busy.
const READY: Duration = Duration::from_secs(120);

pub struct GatewayService {
    pub dir: tempfile::TempDir,
    pub origin: String,
    pub port: u16,
    program: PathBuf,
    running: Option<std::process::Child>,
}

impl GatewayService {
    /// Write the configuration of a new gateway that trusts what `connection` says.
    pub async fn new(connection: &Path, ca: &rtk_testkit::TestCa) -> Self {
        let program = released_binary("rtk-gateway", "rtk-gateway").await;
        let dir = tempfile::tempdir().unwrap();
        let certificate = ca.issue_localhost();
        std::fs::write(dir.path().join("tls.crt"), certificate.cert_pem()).unwrap();
        crate::support::private(
            &dir.path().join("tls.key"),
            certificate.key_pem().as_bytes(),
        );
        let port = rtk_testkit::free_port();
        let origin = format!("https://127.0.0.1:{port}");
        crate::support::write_json(
            &dir.path().join("gateway.json"),
            &json!({
                "state": dir.path().join("state"),
                "listen": format!("127.0.0.1:{port}"),
                "origin": origin,
                "tls_certificate": dir.path().join("tls.crt"),
                "tls_key": dir.path().join("tls.key"),
                "connection": connection,
            }),
        );
        Self {
            dir,
            origin,
            port,
            program,
            running: None,
        }
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    /// A result for this very gateway, with the broker and the endpoint it runs against (§25 B2).
    /// Outside the release job it describes a build of the test profile, which no release ships.
    pub fn evidence_case(&self, case: &str, capabilities: &[&str]) -> EvidenceCase {
        let base = match std::env::var_os("RTK_RELEASE_PLATFORM") {
            Some(_) => xtask::evidence::release_envelope(),
            None => format!("test-profile;{}", std::env::consts::OS),
        };
        let build = rtk_crypto::sha256(&std::fs::read(&self.program).unwrap());
        let configuration = xtask::evidence::release_configuration(&base, &self.program).unwrap();
        EvidenceCase::begin(build, &configuration, case, capabilities)
    }

    /// Have the gateway serve the L3 link `created` from its next start: its operator keeps what
    /// `rtk link create` printed in two files, and names them in the configuration.
    #[cfg(target_os = "linux")]
    pub fn add_link(&self, created: &Value) {
        let mut config: Value =
            serde_json::from_slice(&std::fs::read(self.config()).unwrap()).unwrap();
        let links = config
            .as_object_mut()
            .unwrap()
            .entry("links")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .unwrap();
        let index = links.len();
        let creation = self.dir.path().join(format!("link-{index}.json"));
        let credential = self.dir.path().join(format!("link-{index}.credential"));
        crate::support::write_json(&creation, &created["gateway_creation"]);
        crate::support::private(
            &credential,
            created["authorization"].as_str().unwrap().as_bytes(),
        );
        links.push(json!({"creation": creation, "credential": credential}));
        crate::support::write_json(&self.config(), &config);
    }

    pub fn config(&self) -> PathBuf {
        self.dir.path().join("gateway.json")
    }

    fn command(&self, verb: &str) -> Command {
        let mut command = Command::new(&self.program);
        command.env_clear().arg(verb).arg(self.config());
        command
    }

    /// Run one command to its end: what it printed, or the outcome and reason it was refused with.
    pub fn ask(&self, verb: &str, arguments: &[&str]) -> Result<Value, (String, String)> {
        let output = self.command(verb).args(arguments).output().unwrap();
        if output.status.success() {
            return Ok(serde_json::from_slice(&output.stdout).unwrap());
        }
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        let refusal: Value = text
            .lines()
            .last()
            .and_then(|line| serde_json::from_str(line).ok())
            .unwrap_or_else(|| panic!("rtk-gateway {verb}: {text}"));
        Err((
            refusal["outcome"].as_str().unwrap().to_owned(),
            refusal["reason"].as_str().unwrap().to_owned(),
        ))
    }

    /// The result of an operation the running gateway completed.
    pub fn call(&self, operation: &str, input: &Value) -> Value {
        let reply = self
            .ask("call", &[operation, &input.to_string()])
            .unwrap_or_else(|refusal| panic!("{operation}: {refusal:?}"));
        reply["reply"]["result"].clone()
    }

    /// Serve, and return what the gateway says about itself once it does.
    pub async fn start(&mut self) -> Value {
        use std::io::BufRead;
        assert!(self.running.is_none());
        let mut child = self
            .command("run")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(self.dir.path().join("gateway.stderr"))
                    .unwrap(),
            )
            .spawn()
            .unwrap();
        let output = child.stdout.take().unwrap();
        self.running = Some(child);
        let line = tokio::time::timeout(
            READY,
            tokio::task::spawn_blocking(move || {
                let mut line = String::new();
                std::io::BufReader::new(output)
                    .read_line(&mut line)
                    .unwrap();
                line
            }),
        )
        .await
        .expect("the gateway serves in time")
        .unwrap();
        serde_json::from_str(&line)
            .unwrap_or_else(|_| panic!("the gateway ended before it served: {line:?}"))
    }

    /// End it as a service manager does, and see that it ends well.
    pub async fn stop(&mut self) {
        let mut child = self.running.take().expect("a running gateway");
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(child.id().cast_signed()),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        let status = tokio::task::spawn_blocking(move || child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success(), "{status}");
    }

    /// End it without warning, as a crash or a power cut does.
    pub fn kill(&mut self) {
        let mut child = self.running.take().expect("a running gateway");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// Give `principal` a credential for `threads`; returns its `Authorization` value.
    pub fn delegate(
        &self,
        principal: PrincipalId,
        space: SpaceId,
        threads: &[rtk_types::ThreadId],
        rights: &[&str],
        lifetime: rtk_types::DurationMs,
    ) -> zeroize::Zeroizing<String> {
        self.delegate_of(principal, space, threads, rights, lifetime, &json!([]))
            .unwrap()
    }

    /// [`Self::delegate`], naming who else receives what it reads.
    pub fn delegate_of(
        &self,
        principal: PrincipalId,
        space: SpaceId,
        threads: &[rtk_types::ThreadId],
        rights: &[&str],
        lifetime: rtk_types::DurationMs,
        services: &Value,
    ) -> Result<zeroize::Zeroizing<String>, (String, String)> {
        let expiry = rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(lifetime);
        let input = json!({
            "principal": principal, "class": "GD", "space": space, "threads": threads,
            "rights": rights, "expiry": expiry, "services": services,
        });
        let created = self.ask("call", &["delegate.create", &input.to_string()])?;
        let created = &created["reply"]["result"];
        let file = self
            .dir
            .path()
            .join("state/delegate-handoffs")
            .join(created["credential_proposal"].as_str().unwrap());
        Ok(zeroize::Zeroizing::new(format!(
            "Bearer {}",
            std::fs::read_to_string(file).unwrap()
        )))
    }
}

impl Drop for GatewayService {
    fn drop(&mut self) {
        if let Some(mut child) = self.running.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// An agent that can send a header and a `POST` and nothing else (§17.4, R1): stock `curl`.
pub struct Curl {
    origin: String,
    ca: PathBuf,
}

impl Curl {
    pub fn new(gateway: &GatewayService, ca: &rtk_testkit::TestCa) -> Self {
        let file = gateway.dir.path().join("public-ca.pem");
        std::fs::write(&file, ca.cert_pem()).unwrap();
        Self {
            origin: gateway.origin.clone(),
            ca: file,
        }
    }

    pub fn run(
        &self,
        path: &str,
        authorization: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let (status, body, _) = self.run_with(path, authorization, body, None);
        (status, body)
    }

    pub fn run_with(
        &self,
        path: &str,
        authorization: Option<&str>,
        body: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> (u16, String, String) {
        use std::io::Write;
        let mut command = Command::new("curl");
        command
            .env_clear()
            .args(["--silent", "--show-error", "--max-time", "60", "--cacert"])
            .arg(&self.ca)
            .args([
                "--write-out",
                "\n%{http_code}\n%header{ratatoskr-link}",
                "--config",
                "-",
            ])
            .arg(format!("{}{path}", self.origin))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(body) = body {
            command
                .args([
                    "--header",
                    "Content-Type: application/json",
                    "--data-binary",
                ])
                .arg(body);
        }
        let mut child = command.spawn().expect("curl is installed");
        // The credential goes in on stdin, never on a command line that others can read.
        let mut input = child.stdin.take().unwrap();
        if let Some(value) = authorization {
            writeln!(input, "header = \"Authorization: {value}\"").unwrap();
        }
        if let Some(key) = idempotency_key {
            writeln!(input, "header = \"Idempotency-Key: {key}\"").unwrap();
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "curl {path}: {}", output.status);
        let text = String::from_utf8(output.stdout).unwrap();
        let (text, guide) = text.rsplit_once('\n').unwrap();
        let (body, status) = text.rsplit_once('\n').unwrap();
        (status.parse().unwrap(), body.to_owned(), guide.to_owned())
    }

    pub fn get(&self, path: &str) -> (u16, String) {
        self.run(path, None, None)
    }

    pub fn post(&self, path: &str, authorization: &str, body: &Value) -> (u16, String) {
        self.run(path, Some(authorization), Some(&body.to_string()))
    }

    /// Leave `content` at `path`, under an idempotency key if there is one.
    #[cfg(target_os = "linux")]
    pub fn deposit(
        &self,
        path: &str,
        authorization: Option<&str>,
        content: &str,
        idempotency_key: Option<&str>,
    ) -> (u16, String) {
        let (status, body, _) = self.run_with(path, authorization, Some(content), idempotency_key);
        (status, body)
    }

    /// One REST operation: its reply, or the refusal that came before any operation ran.
    pub fn operation(&self, name: &str, authorization: &str, input: &Value) -> Value {
        let (_, body) = self.post(&format!("/v1/operations/{name}"), authorization, input);
        let value: Value = serde_json::from_str(&body).unwrap_or_else(|_| panic!("{name}: {body}"));
        match value.get("reply") {
            Some(reply) => reply.clone(),
            None => value,
        }
    }

    /// The same operation as an MCP tool call.
    pub fn tool(&self, name: &str, authorization: &str, input: &Value) -> Value {
        let (status, body) = self.post(
            "/mcp",
            authorization,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": name, "arguments": input}}),
        );
        assert_eq!(status, 200, "{body}");
        let value: Value = serde_json::from_str(&body).unwrap();
        value["result"]["structuredContent"]["reply"].clone()
    }
}

pub fn request_id() -> RequestId {
    RequestId::from_bytes(rand_id())
}

pub fn rand_id() -> [u8; 16] {
    let mut bytes = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    bytes
}
