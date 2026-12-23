//! Owned component processes and authenticated daemon IPC (PRD §6.14, §25 B4).
use crate::{
    Error,
    ipc::{Bootstrap, Command, Control, Response, send_command},
};
use rtk_ipc::{AuthenticatedUnixStream, PeerAuthorization, UnixIpcListener};
use std::{os::unix::fs::MetadataExt, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Child};
use zeroize::Zeroizing;

/// A component has exactly one daemon controller. Cancellation discards the framing
/// connection and kills only this owned child; Tokio reaps children on drop.
pub struct Component {
    child: Child,
    stream: Option<AuthenticatedUnixStream>,
    _directory: tempfile::TempDir,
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
            UnixIpcListener::bind(&path, PeerAuthorization::for_current_user(registry)).await?;
        let uid = std::fs::metadata(directory.path())?.uid();
        let mut process = tokio::process::Command::new(binary);
        process.env_clear();
        if let Some(failpoints) = std::env::var_os("RTK_FAILPOINTS") {
            process.env("RTK_FAILPOINTS", failpoints);
        }
        let child = process
            .arg("--control")
            .arg(&path)
            .arg(uid.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        let mut component = Self {
            child,
            stream: None,
            _directory: directory,
        };
        let mut seed = Zeroizing::new(Vec::new());
        bootstrap.write_to(&mut *seed)?;
        let mut input = component.child.stdin.take().ok_or(Error::Transport)?;
        tokio::time::timeout(Duration::from_secs(10), async {
            input.write_all(&seed).await?;
            input.shutdown().await?;
            drop(input);
            let stream = listener.accept().await?.authenticate().await?;
            if let Some(pid) = stream.peer_credentials().pid
                && Some(pid) != component.child.id()
            {
                return Err(Error::PolicyDenied);
            }
            component.stream = Some(stream);
            Ok::<_, Error>(())
        })
        .await
        .map_err(|_| Error::Transport)??;
        Ok(component)
    }

    /// Whether the child has already exited (crashed or stopped), without waiting for it.
    pub fn has_exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    pub async fn request(&mut self, command: Command) -> Result<Response, Error> {
        let mut stream = self.stream.take().ok_or(Error::Inactive)?;
        // A cancelled or failed request never puts a partially read stream back.
        let response = tokio::time::timeout(Duration::from_secs(3), async {
            send_command(&mut stream, &command).await?;
            let bytes = Zeroizing::new(stream.recv().await?);
            Response::decode(&bytes)
        })
        .await
        .map_err(|_| Error::Transport)??;
        self.stream = Some(stream);
        match response {
            Response::Refused { outcome, .. } => Err(Error::Peer(outcome)),
            response => Ok(response),
        }
    }
    pub async fn control(&mut self, control: Control) -> Result<Response, Error> {
        self.request(Command::Control(control)).await
    }
    pub async fn stop(mut self) -> Result<(), Error> {
        let result = self.control(Control::Stop).await;
        self.stream = None;
        if result.is_err() {
            self.child.kill().await?;
        }
        let status = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        match status {
            Ok(Ok(status)) if status.success() && matches!(result, Ok(Response::Ack)) => Ok(()),
            _ => {
                self.child.kill().await?;
                self.child.wait().await?;
                Err(Error::Transport)
            }
        }
    }
}
