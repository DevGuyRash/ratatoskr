//! PRD §§4.8, 17.2. Network limits through a real loopback TCP listener.
use rtk_mcp::{Access, McpServer, Network};
use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

async fn serve(seconds: u64) -> (SocketAddr, JoinSet<std::io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let access = Access::local(
        Zeroizing::new("Bearer fixture".to_owned()),
        vec![],
        Some(now + seconds),
    )
    .unwrap();
    let mut tasks = JoinSet::new();
    tasks.spawn(Network::new(McpServer::new(None), access).serve(listener, None));
    (address, tasks)
}

async fn request(address: SocketAddr, path: &str, status: u16) -> BufReader<TcpStream> {
    let mut stream = BufReader::new(TcpStream::connect(address).await.unwrap());
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer fixture\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    assert!(line.starts_with(&format!("HTTP/1.1 {status} ")), "{line}");
    loop {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            return stream;
        }
    }
}

#[tokio::test]
async fn session_and_connection_caps_release_room_on_disconnect() {
    let (address, mut tasks) = serve(120).await;
    timeout(Duration::from_secs(15), async {
        let mut held = vec![];
        for _ in 0..32 {
            held.push(request(address, "/sse", 200).await);
        }
        held.push(request(address, "/sse", 503).await);
        for _ in 33..64 {
            held.push(request(address, "/mcp", 405).await);
        }
        let mut excess = TcpStream::connect(address).await.unwrap();
        assert!(matches!(excess.read_u8().await,Err(err) if matches!(err.kind(),std::io::ErrorKind::UnexpectedEof|std::io::ErrorKind::ConnectionReset)));
        drop(held);
        // Wait for the peer to observe FIN before opening a fresh session.
        tokio::time::sleep(Duration::from_millis(100)).await;
        request(address,"/sse",200).await;
    }).await.unwrap();
    tasks.shutdown().await;
}

#[tokio::test]
async fn expiry_finishes_an_open_event_stream_and_refuses_new_requests() {
    let (address, mut tasks) = serve(3).await;
    timeout(Duration::from_secs(6), async {
        let mut stream = request(address, "/sse", 200).await;
        let mut data = String::new();
        while !data.ends_with("0\r\n\r\n") {
            assert_ne!(stream.read_line(&mut data).await.unwrap(), 0);
        }
        assert!(data.contains("event: endpoint\n"));
        request(address, "/sse", 401).await;
    })
    .await
    .unwrap();
    tasks.shutdown().await;
}
