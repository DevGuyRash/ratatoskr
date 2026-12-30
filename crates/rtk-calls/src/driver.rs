//! The daemon's side of a component (PRD §6.14, §25 B4): a process it owns, or one call at a
//! forwarder that somebody else runs.
use crate::{
    Error,
    ipc::{Bootstrap, Command, Control, Response},
    link::Link,
    service::Access,
};
use rtk_ipc::{IpcListener, PeerAuthorization};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Child};
use zeroize::Zeroizing;

/// A component has exactly one daemon controller. Cancellation discards the framing
/// connection and kills only this owned child; Tokio reaps children on drop.
pub struct Component {
    /// The child, with the directory of its socket. Somebody else's forwarder has none.
    process: Option<(Child, tempfile::TempDir)>,
    link: Option<Link>,
}
impl Component {
    pub async fn spawn(
        binary: &Path,
        rng: &mut (dyn rtk_crypto::Rng + Send),
    ) -> Result<Self, Error> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.sock");
        let bootstrap = Bootstrap::generate(rng)?;
        let (registry, _) = bootstrap.registry()?;
        let listener =
            IpcListener::bind(&path, PeerAuthorization::for_current_user(registry)).await?;
        let mut process = tokio::process::Command::new(binary);
        process.env_clear().envs(rtk_env::log::child_env());
        if let Some(failpoints) = std::env::var_os("RTK_FAILPOINTS") {
            process.env("RTK_FAILPOINTS", failpoints);
        }
        // Without it Windows finds no network provider.
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            process.env("SystemRoot", root);
        }
        let mut child = process
            .arg("--control")
            .arg(&path)
            .arg(rtk_ipc::current_user_id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        let mut seed = Zeroizing::new(Vec::new());
        bootstrap.write_to(&mut *seed)?;
        let mut input = child.stdin.take().ok_or(Error::Transport)?;
        let stream = tokio::time::timeout(Duration::from_secs(10), async {
            input.write_all(&seed).await?;
            input.shutdown().await?;
            drop(input);
            let stream = listener.accept().await?.authenticate().await?;
            if let Some(pid) = stream.peer_credentials().pid
                && Some(pid) != child.id()
            {
                return Err(Error::PolicyDenied);
            }
            Ok::<_, Error>(stream)
        })
        .await
        .map_err(|_| Error::Transport)??;
        Ok(Self {
            process: Some((child, directory)),
            link: Some(Link::Local(stream)),
        })
    }

    /// Take a place for one call at the forwarder that `access` was given for.
    pub async fn connect(access: &Access) -> Result<Self, Error> {
        Ok(Self {
            process: None,
            link: Some(access.connect().await?),
        })
    }

    /// Whether the component is gone, without waiting for it: the child has exited (crashed or
    /// stopped), or the connection to somebody else's forwarder has failed.
    pub fn has_exited(&mut self) -> bool {
        match &mut self.process {
            Some((child, _)) => !matches!(child.try_wait(), Ok(None)),
            None => self.link.is_none(),
        }
    }

    pub async fn request(&mut self, command: Command) -> Result<Response, Error> {
        rtk_env::log::observe(
            rtk_env::log::Step::Media,
            Some(Duration::from_secs(3)),
            async {
                // Keys and audio never leave this host.
                if self.process.is_none() && !matches!(command, Command::Control(_)) {
                    return Err(Error::PolicyDenied);
                }
                let mut link = self.link.take().ok_or(Error::Inactive)?;
                // A cancelled or failed request never puts a partially read connection back.
                let response = tokio::time::timeout(Duration::from_secs(3), async {
                    link.send(&command.encode()?).await?;
                    let bytes = Zeroizing::new(link.recv().await?);
                    Response::decode(&bytes)
                })
                .await
                .map_err(|_| Error::Transport)??;
                self.link = Some(link);
                match response {
                    Response::Refused { outcome, .. } => Err(Error::Peer(outcome)),
                    response => Ok(response),
                }
            },
        )
        .await
    }
    pub async fn control(&mut self, control: Control) -> Result<Response, Error> {
        self.request(Command::Control(control)).await
    }
    pub async fn stop(mut self) -> Result<(), Error> {
        let result = self.control(Control::Stop).await;
        self.link = None;
        let Some((child, _)) = &mut self.process else {
            return result.map(drop);
        };
        if result.is_err() {
            child.kill().await?;
        }
        let status = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        match status {
            Ok(Ok(status)) if status.success() && matches!(result, Ok(Response::Ack)) => Ok(()),
            _ => {
                child.kill().await?;
                child.wait().await?;
                Err(Error::Transport)
            }
        }
    }
}
