//! Real daemon and custodian fixture for the operation families. Calling `up` starts the
//! embedded broker; tests of offline paths create spaces directly without calling `up`.
#![allow(dead_code)]

use rtk_api::{
    Operation,
    dto::{Reply, Response},
};
use std::{
    io::{Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub struct Daemon {
    pub state: tempfile::TempDir,
    pub client: rtk_api::LocalClient,
    pub authorization: rtk_ipc::BearerToken,
    pub authorization_seed: zeroize::Zeroizing<[u8; 32]>,
    child: Option<Child>,
    pub binary: PathBuf,
}

impl Daemon {
    pub async fn start() -> Self {
        Self::start_in(rtk_testkit::private_tempdir().unwrap()).await
    }

    pub async fn start_in(state: tempfile::TempDir) -> Self {
        Self::start_configured(state, None).await
    }

    pub async fn start_with_failpoints(failpoints: &str) -> Self {
        Self::start_configured(rtk_testkit::private_tempdir().unwrap(), Some(failpoints)).await
    }

    async fn start_configured(state: tempfile::TempDir, failpoints: Option<&str>) -> Self {
        let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
            .await
            .unwrap();
        Self::start_binary(state, binary, failpoints).await
    }

    /// Start `binary`, an `rtkd` executable, such as a copy laid out as a distribution.
    pub async fn start_binary(
        state: tempfile::TempDir,
        binary: std::path::PathBuf,
        failpoints: Option<&str>,
    ) -> Self {
        Self::configured_binary(state, binary, failpoints, false).await
    }

    pub async fn start_traced() -> Self {
        let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
            .await
            .unwrap();
        Self::configured_binary(rtk_testkit::private_tempdir().unwrap(), binary, None, true).await
    }

    async fn configured_binary(
        state: tempfile::TempDir,
        binary: PathBuf,
        failpoints: Option<&str>,
        trace: bool,
    ) -> Self {
        let (child, client, authorization, authorization_seed) =
            Self::launch(&binary, state.path(), failpoints, trace);
        let mut fixture = Self {
            state,
            client,
            authorization,
            authorization_seed,
            child: Some(child),
            binary,
        };
        fixture.ready().await;
        fixture
    }

    fn launch(
        binary: &std::path::Path,
        state: &std::path::Path,
        failpoints: Option<&str>,
        trace: bool,
    ) -> (
        Child,
        rtk_api::LocalClient,
        rtk_ipc::BearerToken,
        zeroize::Zeroizing<[u8; 32]>,
    ) {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let mut command = Command::new(binary);
        command
            .args(["run", "--state-dir"])
            .arg(state)
            .arg("--token-stdin")
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if trace {
            command.env(rtk_env::JsonLinesSink::DECISION_TRACE, "1");
        }
        if let Some(failpoints) = failpoints {
            command.env(rtk_env::failpoints::ENV_VAR, failpoints);
        }
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(&*seed).unwrap();
        let mut client =
            rtk_api::LocalClient::new(state.join("api/rtkd.sock"), rtk_ipc::current_user_id());
        client.set_token(token.authorization_header());
        (child, client, token.authorization_header(), seed)
    }

    async fn ready(&mut self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            let child = self.child.as_mut().unwrap();
            if let Some(status) = child.try_wait().unwrap() {
                let mut error = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut error)
                    .unwrap();
                panic!("daemon exited: {status}: {error}");
            }
            if let Ok(response) = self
                .client
                .call::<rtk_api::ops::DaemonStatus>(&rtk_api::dto::Empty {}, Duration::from_secs(2))
                .await
            {
                let status = completed(response);
                assert!(
                    status
                        .running
                        .contains(&rtk_api::dto::DaemonRole::Custodian)
                );
                assert!(status.running.contains(&rtk_api::dto::DaemonRole::Endpoint));
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "daemon startup timeout"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn call<O: Operation>(&self, input: &O::Request) -> Response<O::Result> {
        self.client
            .call::<O>(input, Duration::from_secs(60))
            .await
            .unwrap()
    }

    pub async fn up(&self) -> rtk_api::dto::UpResult {
        completed(
            self.call::<rtk_api::ops::Up>(&rtk_api::dto::UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
        )
    }

    /// The message with this text, once the daemon's broker sequenced it. A send waits for that
    /// only briefly and then answers `durably-queued`.
    pub async fn sequenced(&self, space: rtk_types::SpaceId, text: &str) -> rtk_types::MessageRef {
        let search = rtk_api::dto::SearchRequest {
            space: Some(space),
            query: text.into(),
            page: page(Some(space), 10),
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let found = completed(self.call::<rtk_api::ops::MessageSearch>(&search).await);
                if let Some(found) = found.items.into_iter().next() {
                    return found.message;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the broker sequences the message")
    }

    pub async fn restart(&mut self) {
        self.restart_with_trace(false).await;
    }

    pub async fn restart_with_trace(&mut self, trace: bool) {
        self.stop();
        let (child, client, authorization, authorization_seed) =
            Self::launch(&self.binary, self.state.path(), None, trace);
        self.child = Some(child);
        self.client = client;
        self.authorization = authorization;
        self.authorization_seed = authorization_seed;
        self.ready().await;
    }

    #[cfg(unix)]
    pub async fn expect_crash(&mut self, boundary: &str) {
        use std::os::unix::process::ExitStatusExt;
        let status = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("daemon reaches the crash boundary");
        assert_eq!(status.signal(), Some(nix::libc::SIGABRT));
        let mut child = self.child.take().unwrap();
        child.wait().unwrap();
        let mut error = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut error)
            .unwrap();
        assert!(
            error.contains(&format!("rtk failpoint {boundary}: crash")),
            "{error}"
        );
    }

    pub fn kill(&mut self) {
        let mut child = self.child.take().expect("running daemon");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            #[cfg(windows)]
            let _ = child.kill();
            #[cfg(unix)]
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(child.id() as i32),
                nix::sys::signal::Signal::SIGTERM,
            );
            let deadline = Instant::now() + Duration::from_secs(15);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            child.wait().unwrap();
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        reply => panic!("expected completed, got {reply:?}"),
    }
}

pub fn outcome<T: std::fmt::Debug>(response: Response<T>, expected: rtk_types::Outcome) {
    match response.reply {
        Reply::Reported {
            outcome,
            result,
            proposal_id,
            ..
        } => {
            assert_eq!(outcome, expected);
            assert!(result.is_none());
            assert!(proposal_id.is_none());
        }
        reply => panic!("expected {expected}, got {reply:?}"),
    }
}

pub fn page(space: Option<rtk_types::SpaceId>, limit: u32) -> rtk_api::dto::PageRequest {
    rtk_api::dto::PageRequest {
        space,
        cursor: None,
        limit,
    }
}

pub fn solo() -> rtk_api::dto::SpaceCreateRequest {
    rtk_api::dto::SpaceCreateRequest {
        external_rejoin: false,
        name: "template.solo".into(),
        template: "template.solo".parse().unwrap(),
        confidentiality: rtk_types::Confidentiality::Sealed,
        discoverability: rtk_types::Discoverability::Private,
        required_capabilities: Vec::new(),
        required_proven: Vec::new(),
        keep_little: false,
        default_burn: None,
        retention: None,
        policy: None,
        profile: rtk_api::dto::CryptoProfile::Standard,
        history_policy: rtk_api::dto::HistoryPolicy::ReShare,
        archive_custodians: Vec::new(),
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    }
}
