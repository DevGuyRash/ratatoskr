//! Both ends in one process, over the channel that the two processes have.
use super::*;
use std::io::Seek;

fn office(runtime: &Path) -> Office {
    Office {
        service: Service::Endpoint,
        runtime: runtime.to_owned(),
        state: runtime.to_owned(),
        installation: None,
        dns: None,
    }
}
/// The second process's side, for a test that starts the one that asks.
#[cfg(target_os = "linux")]
pub(crate) async fn answer(channel: UnixStream, runtime: std::path::PathBuf) -> Result<()> {
    serve(channel, Arc::new(office(&runtime))).await
}
pub(crate) fn both(runtime: &Path) -> (&'static Outside, tokio::task::JoinHandle<Result<()>>) {
    let (near, far) = UnixStream::pair().unwrap();
    let serving = tokio::spawn(serve(far, Arc::new(office(runtime))));
    // The process that asks has one for as long as it lasts.
    (Box::leak(Box::new(Outside::over(near))), serving)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_opened_outside_is_used_here() {
    let directory = tempfile::tempdir().unwrap();
    let (outside, _serving) = both(directory.path());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    // Every one has an answer of its own, however many there are at once.
    let mut opened = tokio::task::JoinSet::new();
    for _ in 0..20 {
        opened.spawn(async move { outside.connect(address, None).await });
    }
    let mut accepted = std::collections::BTreeMap::new();
    for _ in 0..20 {
        let (stream, from) = listener.accept().await.unwrap();
        accepted.insert(from, stream);
    }
    while let Some(stream) = opened.join_next().await {
        let mut stream = stream.unwrap().unwrap();
        let mut other = accepted.remove(&stream.local_addr().unwrap()).unwrap();
        stream.write_u8(7).await.unwrap();
        assert_eq!(other.read_u8().await.unwrap(), 7);
    }
    assert!(accepted.is_empty());
    drop(listener);
    assert!(outside.connect(address, None).await.is_err());
    // A family that the source is not of is refused, not replaced.
    let source = Some("::1".parse().unwrap());
    assert!(outside.connect(address, source).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_room_has_its_sockets_and_goes_with_the_one_who_asked() {
    let directory = tempfile::tempdir().unwrap();
    let (outside, _serving) = both(directory.path());
    let own = rtk_ipc::current_user_id();
    let mut room = outside.room("creator-").await.unwrap();
    assert!(room.path().starts_with(directory.path()));
    let listener = room.listen("ingest.sock", &[own]).await.unwrap();
    let socket = room.path().join("ingest.sock");
    let (client, accepted) = tokio::join!(rtk_ipc::connect_stream(&socket), listener.accept());
    let (mut client, (mut accepted, peer)) = (client.unwrap(), accepted.unwrap());
    assert_eq!(peer.uid, own);
    client.write_u8(7).await.unwrap();
    assert_eq!(accepted.read_u8().await.unwrap(), 7);

    let mut file = room.readable("ingest.token").await.unwrap();
    file.write_all(b"written here").unwrap();
    let path = room.path().join("ingest.token");
    assert_eq!(std::fs::read(&path).unwrap(), b"written here");

    for name in ["../out.sock", "/tmp/out.sock", ".hidden", ""] {
        assert_eq!(
            room.listen(name, &[own]).await.err().unwrap().outcome(),
            Outcome::PolicyDenied,
            "{name:?}"
        );
    }
    let path = room.path().to_owned();
    drop(room);
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while path.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn only_what_the_custodian_needs_is_answered() {
    let directory = tempfile::tempdir().unwrap();
    let (outside, serving) = both(directory.path());
    let refused = tokio::task::spawn_blocking(|| outside.configured("../operator"))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // Everything the administrator can change while the custodian serves.
    for kind in [
        "broker",
        "kt-trust",
        "partner-orgs",
        "backup-key",
        "import-device",
    ] {
        let answer = tokio::task::spawn_blocking(move || outside.configured(kind)).await;
        assert!(answer.unwrap().is_ok(), "{kind}");
    }
    assert_eq!(
        outside.whole().await.unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    assert!(outside.resolve("name.invalid").await.is_err());
    let (_, mut segment) = tokio::task::spawn_blocking(|| outside.segment())
        .await
        .unwrap()
        .unwrap();
    segment.write_all(b"line\n").unwrap();
    assert_eq!(segment.stream_position().unwrap(), 5);

    // Neither end outlasts the other.
    let ended = tokio::spawn(outside.ended());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!ended.is_finished());
    outside
        .channel
        .lock()
        .unwrap()
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    serving.await.unwrap().unwrap();
}
