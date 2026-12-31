//! Listening on this computer's loopback addresses from inside an AppContainer (PRD §17.5).
//!
//! Windows lets nothing outside a container connect to a loopback address that a program in it
//! listens on, and an operator's own proxy does just that. So the process outside that started the
//! contained one listens in its place ([`serve`]) and hands every connection over by a pipe that
//! only that account and its container can open. It reads nothing of what it passes on.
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
const FRAME: usize = 64;
/// Connections of one service that are open at once.
const CONNECTIONS: usize = 256;

fn unavailable() -> io::Error {
    io::ErrorKind::AddrNotAvailable.into()
}
fn io_error(error: IpcError) -> io::Error {
    match error {
        IpcError::Io(error) => error,
        _ => unavailable(),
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

/// Listen on `address`, and say by which address it is reached.
pub(super) async fn listen(address: SocketAddr) -> io::Result<(TcpListener, SocketAddr)> {
    let door = match std::env::var_os(DOOR) {
        Some(door) if address.ip().is_loopback() && rtk_crypto::private_fs::in_container() => {
            PathBuf::from(door)
        }
        _ => {
            let listener = TcpListener::bind(address).await?;
            let address = listener.local_addr()?;
            return Ok((listener, address));
        }
    };
    let mut asked = connect_stream(&door).await.map_err(io_error)?;
    say(&mut asked, &format!("listen {address}")).await?;
    let reached = hear(&mut asked).await?.parse().map_err(|_| unavailable())?;
    // Within one process a container's loopback works.
    let inside = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let here = inside.local_addr()?;
    tokio::spawn(async move {
        while let Ok(number) = hear(&mut asked).await {
            let door = door.clone();
            tokio::spawn(async move {
                let Ok(mut pipe) = connect_stream(&door).await else {
                    return;
                };
                if say(&mut pipe, &format!("take {number}")).await.is_ok()
                    && let Ok(socket) = TcpStream::connect(here).await
                {
                    pass(pipe, socket).await;
                }
            });
        }
        rtk_crypto::log::note!(
            Warn,
            rtk_crypto::log::Step::Ipc,
            "the process that listens on this computer's own addresses for this one ended"
        );
    });
    Ok((inside, reached))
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
            if let Some(number) = order.strip_prefix("take ") {
                let socket = number.parse().ok().and_then(|number: u64| {
                    waiting
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&number)
                });
                if let (Some(socket), Ok(_room)) = (socket, room.acquire().await) {
                    pass(stream, socket).await;
                }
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
    let listener = TcpListener::bind(address).await?;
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
        serving.abort();
    }
}
