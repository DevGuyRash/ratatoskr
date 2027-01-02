//! Listening on this computer's loopback addresses from inside an AppContainer (PRD §17.5).
//!
//! Windows lets nothing outside a container connect to a loopback address that a program in it
//! listens on, and an operator's own proxy does just that. So the process outside that started the
//! contained one listens in its place ([`serve`]) and hands every connection over by a pipe that
//! only that account and its container can open. It reads nothing of what it passes on.
//!
//! Windows also tells a container nothing about the members of a group, so the same process asks
//! whether the operator administers the computer ([`administers`]).
use super::{IpcError, LocalStream, PeerListener, connect_stream, read_frame, write_frame};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::net::{TcpListener, TcpStream};

/// Names the door to the contained program and to what it starts.
pub const DOOR: &str = "RTK_LOOPBACK_DOOR";
const FRAME: usize = 256;
/// Connections of one service that are open at once.
const CONNECTIONS: usize = 256;

static UNAVAILABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn record_failure(error: &io::Error) {
    rtk_crypto::log::note!(
        Warn,
        rtk_crypto::log::Step::Ipc,
        "the service supervisor did not open a local connection",
        os_error = error.raw_os_error().unwrap_or_default(),
        development_detail = error.to_string()
    );
    UNAVAILABLE.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(super) fn unavailable_seen() -> bool {
    UNAVAILABLE.load(std::sync::atomic::Ordering::Relaxed)
}

fn unavailable() -> io::Error {
    io::ErrorKind::AddrNotAvailable.into()
}
fn io_error(error: IpcError) -> io::Error {
    match error {
        IpcError::Io(error) => error,
        error => io::Error::new(io::ErrorKind::AddrNotAvailable, error.to_string()),
    }
}
async fn say(stream: &mut LocalStream, text: &str) -> io::Result<()> {
    write_frame(stream, text.as_bytes(), FRAME)
        .await
        .map_err(io_error)
}
async fn hear(stream: &mut LocalStream) -> io::Result<String> {
    let bytes = read_frame(stream, FRAME).await.map_err(io_error)?;
    String::from_utf8(bytes).map_err(|_| unavailable())
}

/// Until one side is done. A pipe cannot say that only one direction ended.
async fn pass(mut pipe: LocalStream, mut socket: TcpStream) {
    let (mut from_pipe, mut to_pipe) = tokio::io::split(&mut pipe);
    let (mut from_socket, mut to_socket) = socket.split();
    tokio::select! {
        _ = tokio::io::copy(&mut from_pipe, &mut to_socket) => {}
        _ = tokio::io::copy(&mut from_socket, &mut to_pipe) => {}
    }
}

fn path() -> io::Result<PathBuf> {
    std::env::var_os(DOOR)
        .map(PathBuf::from)
        .ok_or_else(unavailable)
}

async fn checked(path: &std::path::Path) -> io::Result<LocalStream> {
    let pipe = connect_stream(path).await.map_err(io_error)?;
    if super::peer_credentials(&pipe).map_err(io_error)?.uid != super::current_user_id() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(pipe)
}

/// [`rtk_ipc::administers`](super::administers), asked by the process outside the container.
pub async fn administers(account: &str) -> io::Result<bool> {
    let asked = async {
        let mut pipe = checked(&path()?).await?;
        say(&mut pipe, &format!("administers {account}")).await?;
        match hear(&mut pipe).await?.as_str() {
            "yes" => Ok(true),
            "no" => Ok(false),
            _ => Err(unavailable()),
        }
    };
    tokio::time::timeout(super::HANDSHAKE_TIMEOUT, asked)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// rtk-net calls this only after its usual validation and address pinning.
/// Keep the TCP interface used by TLS and STARTTLS inside the container.
pub async fn connect(address: SocketAddr) -> io::Result<TcpStream> {
    async { connect_at(&path()?, address).await }
        .await
        .inspect_err(record_failure)
}

async fn connect_at(path: &std::path::Path, address: SocketAddr) -> io::Result<TcpStream> {
    let mut pipe = checked(path).await?;
    say(&mut pipe, &format!("connect {address}")).await?;
    if hear(&mut pipe).await? != "connected" {
        return Err(unavailable());
    }
    let here = if address.is_ipv4() {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
    };
    let listener = TcpListener::bind(here).await?;
    let socket = TcpStream::connect(listener.local_addr()?).await?;
    let (relay, peer) = listener.accept().await?;
    if socket.local_addr()? != peer {
        return Err(unavailable());
    }
    tokio::spawn(pass(pipe, relay));
    Ok(socket)
}

pub(super) struct Registration(tokio::task::JoinHandle<()>);
impl Drop for Registration {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Listen on the service manager side until the caller drops the registration.
pub(super) async fn listen(address: SocketAddr) -> io::Result<super::Listening> {
    register(address).await.inspect_err(record_failure)
}

async fn register(address: SocketAddr) -> io::Result<super::Listening> {
    let door = path()?;
    let mut asked = checked(&door).await?;
    say(&mut asked, &format!("listen {address}")).await?;
    let answer = hear(&mut asked).await?;
    if answer == "busy" {
        return Err(io::ErrorKind::AddrInUse.into());
    }
    let reached: SocketAddr = answer.parse().map_err(|_| unavailable())?;
    if reached.ip() != address.ip() || (address.port() != 0 && reached != address) {
        return Err(unavailable());
    }
    let inside = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let here = inside.local_addr()?;
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok(number) = hear(&mut asked).await {
            while connections.try_join_next().is_some() {}
            if connections.len() >= CONNECTIONS {
                continue;
            }
            let door = door.clone();
            connections.spawn(async move {
                let Ok(mut pipe) = checked(&door).await else {
                    return;
                };
                if say(&mut pipe, &format!("take {number}")).await.is_ok()
                    && let Ok(socket) = TcpStream::connect(here).await
                {
                    pass(pipe, socket).await;
                }
            });
        }
        record_failure(&io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "the service supervisor stopped forwarding local connections",
        ));
    });
    Ok(super::Listening {
        socket: inside,
        address: reached,
        _registration: Some(Registration(task)),
    })
}

type Waiting = Arc<Mutex<HashMap<u64, TcpStream>>>;

/// Listen for the contained program behind `door` until this future is dropped.
pub async fn serve(door: PeerListener) {
    let waiting = Waiting::default();
    let room = Arc::new(tokio::sync::Semaphore::new(CONNECTIONS));
    let mut tasks = tokio::task::JoinSet::new();
    let mut listeners = 0_u64;
    loop {
        while tasks.try_join_next().is_some() {}
        let Ok((mut stream, _)) = door.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        listeners += 1;
        let (waiting, room, first) = (waiting.clone(), room.clone(), listeners << 32);
        tasks.spawn(async move {
            let Ok(Ok(order)) =
                tokio::time::timeout(super::HANDSHAKE_TIMEOUT, hear(&mut stream)).await
            else {
                return;
            };
            if let Some(address) = order.strip_prefix("connect ") {
                let Ok(address) = address.parse::<SocketAddr>() else {
                    return;
                };
                if !address.ip().is_loopback() {
                    rtk_crypto::log::note!(
                        Refused,
                        rtk_crypto::log::Step::Ipc,
                        "service pipe accepts only loopback destinations",
                        port = address.port()
                    );
                    return;
                }
                let Ok(_room) = room.try_acquire() else {
                    return;
                };
                if let Ok(Ok(socket)) =
                    tokio::time::timeout(super::HANDSHAKE_TIMEOUT, TcpStream::connect(address))
                        .await
                    && say(&mut stream, "connected").await.is_ok()
                {
                    pass(stream, socket).await;
                }
            } else if let Some(number) = order.strip_prefix("take ") {
                let socket = number.parse().ok().and_then(|number: u64| {
                    waiting
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&number)
                });
                if let (Some(socket), Ok(_room)) = (socket, room.try_acquire()) {
                    pass(stream, socket).await;
                }
            } else if let Some(account) = order.strip_prefix("administers ") {
                let account = account.to_owned();
                let answer = tokio::task::spawn_blocking(move || super::administers(&account))
                    .await
                    .unwrap_or_else(|_| Err(unavailable()));
                let text = match answer {
                    Ok(true) => "yes",
                    Ok(false) => "no",
                    Err(error) => {
                        rtk_crypto::log::note!(
                            Warn,
                            rtk_crypto::log::Step::Ipc,
                            "Windows did not tell the service supervisor whether an account administers this computer",
                            os_error = error.raw_os_error().unwrap_or_default()
                        );
                        "unknown"
                    }
                };
                let _ = say(&mut stream, text).await;
            } else if let Some(address) = order.strip_prefix("listen ")
                && let Err(error) = attend(stream, address, first, &waiting).await
            {
                rtk_crypto::log::note!(
                    Warn,
                    rtk_crypto::log::Step::Ipc,
                    "no longer listening on this computer's own address for the service",
                    os_error = error.raw_os_error().unwrap_or_default()
                );
            }
        });
    }
}

/// Hand over each connection to `address` until the program that asked for it is gone.
async fn attend(
    mut stream: LocalStream,
    address: &str,
    first: u64,
    waiting: &Waiting,
) -> io::Result<()> {
    let address: SocketAddr = address.parse().map_err(|_| unavailable())?;
    // Every other address the contained program listens on itself, as its capabilities let it.
    if !address.ip().is_loopback() {
        return Err(unavailable());
    }
    let listener = match TcpListener::bind(address).await {
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            say(&mut stream, "busy").await?;
            return Err(error);
        }
        result => result?,
    };
    say(&mut stream, &listener.local_addr()?.to_string()).await?;
    let mut mine = std::collections::VecDeque::new();
    let mut byte = [0; 1];
    let ended = 'serving: {
        for number in first.. {
            let socket = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((socket, _)) => socket,
                    Err(error) => break 'serving Err(error),
                },
                // It says nothing more, so this is its end.
                _ = tokio::io::AsyncReadExt::read(&mut stream, &mut byte) => break 'serving Ok(()),
            };
            {
                let mut held = waiting.lock().unwrap_or_else(PoisonError::into_inner);
                held.insert(number, socket);
                mine.push_back(number);
                // One that was not taken gives way to a new one.
                if mine.len() > CONNECTIONS
                    && let Some(oldest) = mine.pop_front()
                {
                    held.remove(&oldest);
                }
            }
            if let Err(error) = say(&mut stream, &number.to_string()).await {
                break 'serving Err(error);
            }
        }
        Ok(())
    };
    let mut held = waiting.lock().unwrap_or_else(PoisonError::into_inner);
    for number in mine {
        held.remove(&number);
    }
    ended
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The contained side is played by hand here, since no test process is in a container.
    #[tokio::test]
    async fn a_connection_to_the_door_reaches_whoever_asked_for_it_and_no_other_address_is_opened()
    {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("door.sock");
        let door = PeerListener::bind(&path, crate::current_user_id())
            .await
            .unwrap();
        let serving = tokio::spawn(serve(door));

        let mut refused = connect_stream(&path).await.unwrap();
        say(&mut refused, "listen 0.0.0.0:0").await.unwrap();
        assert!(hear(&mut refused).await.is_err());

        let mut asked = connect_stream(&path).await.unwrap();
        say(&mut asked, "listen 127.0.0.1:0").await.unwrap();
        let address: SocketAddr = hear(&mut asked).await.unwrap().parse().unwrap();
        let mut caller = TcpStream::connect(address).await.unwrap();
        let number = hear(&mut asked).await.unwrap();
        let mut taken = connect_stream(&path).await.unwrap();
        say(&mut taken, &format!("take {number}")).await.unwrap();
        caller.write_all(b"ask").await.unwrap();
        let mut heard = [0; 3];
        taken.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"ask");
        taken.write_all(b"yes").await.unwrap();
        caller.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"yes");
        drop((caller, taken, asked));
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut local = connect_at(&path, target.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = target.accept().await.unwrap();
        local.write_all(b"out").await.unwrap();
        peer.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"out");
        peer.write_all(b"ack").await.unwrap();
        local.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"ack");
        assert!(
            connect_at(&path, "192.0.2.1:443".parse().unwrap())
                .await
                .is_err()
        );
        serving.abort();
    }
}
