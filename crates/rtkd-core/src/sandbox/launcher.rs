//! The sandbox launcher of a system install where the endpoint's own account cannot confine
//! anything (PRD §17.5): `rtkd sandbox-launcher`.
//!
//! It holds nothing persistent, and does one thing: for an account of this installation it starts
//! a machine without a network, and joins the machine's guest to that connection. What runs there,
//! and with what, the caller says to the guest over that stream ([`super::machine`]); this process
//! reads none of it. A closed connection ends the machine.
//!
//! | System | Account | Why it has one of its own |
//! |---|---|---|
//! | macOS | root | Apple's `container` registers its services with launchd, which lets only root do that outside a person's session |
//! | Windows | a virtual account | `wslc` keeps its images and its virtual machine by account |
//! | FreeBSD | root | only root makes a jail |
//!
//! A client counts a machine as confined because the kernel says that this account answered, and
//! because the guest found the machine without a way out. No agent has that account.
use super::machine::Runtime;
#[cfg(any(target_os = "macos", windows))]
use super::machine::{IMAGE, answers, answers_within};
use crate::{Error, Result, service::Installation};
use rtk_env::log::{Step, note};
use rtk_ipc::{LocalStream, PeerListener, read_frame, write_frame};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, task::JoinSet};

const MAX_ORDER: usize = 16 * 1024;
/// How long either end may take to say what it has to.
const GREETING: Duration = Duration::from_secs(5);
/// How long a machine may take to be made. Its guest has not spoken by then.
const START: Duration = Duration::from_secs(60);
/// Machines of the whole installation at once.
const MAX_MACHINES: usize = 32;
/// How long the runtime may take for its first start, or for the whole image.
#[cfg(any(target_os = "macos", windows))]
const PREPARE: Duration = Duration::from_secs(600);
/// After a failure of the socket.
const AGAIN: Duration = Duration::from_millis(200);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    /// The caller's folder that the machine sees.
    workspace: Option<PathBuf>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Answer {
    /// From here on the connection is the machine's guest.
    Started,
    Refused(String),
}

async fn send(stream: &mut LocalStream, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::malformed("launcher frame"))?;
    Ok(write_frame(stream, &bytes, MAX_ORDER).await?)
}
async fn receive<T: DeserializeOwned>(stream: &mut LocalStream, limit: Duration) -> Result<T> {
    let bytes = tokio::time::timeout(limit, read_frame(stream, MAX_ORDER))
        .await
        .map_err(|_| Error::refused(Outcome::TimedOut, "sandbox launcher"))??;
    serde_json::from_slice(&bytes).map_err(|_| Error::malformed("launcher frame"))
}

/// Ask the launcher at `socket`, which has to be `account`, for a machine.
pub(super) async fn order(
    socket: &Path,
    account: u32,
    workspace: Option<&Path>,
) -> Result<LocalStream> {
    #[cfg(target_os = "freebsd")]
    let connected = match crate::outside::held() {
        Some(outside) => outside.launcher().await,
        None => rtk_ipc::connect_stream(socket).await.map_err(Error::from),
    };
    #[cfg(not(target_os = "freebsd"))]
    let connected = rtk_ipc::connect_stream(socket).await;
    let mut stream = connected
        .map_err(|_| Error::absent("the sandbox launcher of this installation is not running"))?;
    if rtk_ipc::peer_credentials(&stream)?.uid != account {
        return Err(Error::denied("another account answers for the launcher"));
    }
    send(
        &mut stream,
        &Order {
            workspace: workspace.map(Path::to_owned),
        },
    )
    .await?;
    match receive(&mut stream, START + GREETING).await? {
        Answer::Started => Ok(stream),
        Answer::Refused(reason) => Err(Error::Explained {
            outcome: Outcome::CapabilityAbsent,
            reason,
        }),
    }
}

/// The process entry. It serves until `stop`; `ready` is called once it takes orders.
pub async fn run(stop: impl Future<Output = ()>, ready: impl FnOnce() -> Result<()>) -> Result<()> {
    let installation = Installation::for_service()?;
    installation.verify_self()?;
    if rtk_ipc::current_user_id() != installation.launcher_uid()? {
        return Err(Error::denied(
            "the sandbox launcher runs only as the installed service",
        ));
    }
    #[cfg(target_os = "freebsd")]
    super::jail::sweep();
    let listener = PeerListener::bind_for(
        crate::service::launcher_socket(),
        &installation.launcher_clients()?,
    )
    .await?;
    ready()?;
    // A runtime that cannot be prepared answers every order with the reason, not with a service
    // that does not start: everything else of the installation works without it.
    let source = prepare().await;
    if let Err(error) = &source {
        eprintln!(
            "rtkd: agents cannot be confined: {}",
            error.reason().unwrap_or("sandbox launcher")
        );
    }
    let mut machines = JoinSet::new();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            Some(_) = machines.join_next(), if !machines.is_empty() => {}
            accepted = listener.accept(), if machines.len() < MAX_MACHINES => match accepted {
                Ok((stream, peer)) => {
                    let source = source.as_ref().map(Clone::clone).map_err(|error| {
                        error.reason().unwrap_or("sandbox launcher").to_owned()
                    });
                    machines.spawn(async move {
                        if attend(stream, peer.uid, source).await.is_err() {
                            note!(Warn, Step::CellPrepare, "an order for a machine was not served");
                        }
                    });
                }
                Err(rtk_ipc::IpcError::PeerUidMismatch { .. } | rtk_ipc::IpcError::PeerCredentials(_)) => {}
                Err(_) => tokio::time::sleep(AGAIN).await,
            },
        }
    }
    machines.shutdown().await;
    #[cfg(target_os = "freebsd")]
    super::jail::sweep();
    Ok(())
}

async fn attend(
    mut stream: LocalStream,
    peer: u32,
    source: std::result::Result<Runtime, String>,
) -> Result<()> {
    let order: Order = receive(&mut stream, GREETING).await?;
    let begun = match source {
        Ok(source) => tokio::time::timeout(START, begin(&source, &order, peer))
            .await
            .unwrap_or_else(|_| Err(Error::absent("the machine was not made in time")))
            .map_err(|error| error.reason().unwrap_or("sandbox launcher").to_owned()),
        Err(reason) => Err(reason),
    };
    let mut begun = match begun {
        Ok(begun) => begun,
        Err(reason) => return send(&mut stream, &Answer::Refused(reason)).await,
    };
    let joined = async {
        send(&mut stream, &Answer::Started).await?;
        let (mut from, mut to) = tokio::io::split(stream);
        tokio::select! {
            // The caller is gone, and its machine with it.
            _ = tokio::io::copy(&mut from, &mut begun.input) => {}
            _ = async {
                let _ = tokio::io::copy(&mut begun.output, &mut to).await;
                to.shutdown().await
            } => {}
        }
        Ok(())
    }
    .await;
    begun.held.end().await;
    joined
}

#[cfg(target_os = "freebsd")]
async fn prepare() -> Result<Runtime> {
    Ok(Runtime::at("/usr/sbin/jail"))
}
#[cfg(target_os = "freebsd")]
async fn begin(_: &Runtime, order: &Order, peer: u32) -> Result<super::machine::Begun> {
    super::jail::Jail::begin(order.workspace.as_deref(), peer).await
}

/// The runtime of this service's account, with the installation's image in it.
#[cfg(any(target_os = "macos", windows))]
async fn prepare() -> Result<Runtime> {
    let runtime = Runtime::installed()?;
    let program = runtime
        .program()
        .ok_or_else(|| Error::absent("the program that runs virtual machines"))?;
    #[cfg(target_os = "macos")]
    if !answers_within(
        PREPARE,
        program,
        &["system", "start", "--enable-kernel-install"],
    )
    .await
    {
        return Err(Error::absent(
            "Apple's `container` does not start for the sandbox launcher",
        ));
    }
    let image = crate::service::agent_image();
    let image = image
        .to_str()
        .ok_or_else(|| Error::malformed("agent image path"))?;
    // It is the file root installed, so it replaces whatever has its name.
    if !answers_within(PREPARE, program, &["image", "load", "--input", image]).await
        || !answers(program, &["image", "inspect", IMAGE]).await
    {
        return Err(Error::absent(
            "the image given with --agent-image is not a saved `localhost/ratatoskr-agent:latest`",
        ));
    }
    Ok(runtime)
}
#[cfg(any(target_os = "macos", windows))]
async fn begin(source: &Runtime, order: &Order, _: u32) -> Result<super::machine::Begun> {
    if order.workspace.is_some() {
        // The runtime would read and write there as the launcher's account, not as the caller's.
        return Err(Error::absent(
            "a machine of an installed service sees no folder of this computer; leave the workspace out",
        ));
    }
    source.begin(None).await
}
