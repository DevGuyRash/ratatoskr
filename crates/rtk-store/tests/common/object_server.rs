use http::{Request, Response};
use rtk_store::{StoreError, StoreResult};

/// The testkit's S3 fake, and the transport a journal reaches it through: signed requests over
/// its pinned TLS client.
pub async fn fake_s3() -> (
    String,
    rtk_testkit::s3::FakeStore,
    tokio::task::JoinHandle<()>,
    impl Fn(
        Request<Vec<u8>>,
    ) -> std::pin::Pin<Box<dyn Future<Output = StoreResult<Response<Vec<u8>>>> + Send>>
    + Clone
    + Send
    + Sync
    + 'static,
) {
    let (endpoint, state, task, client) = rtk_testkit::s3::fake_s3().await;
    let transport = move |request: Request<Vec<u8>>| {
        let client = client.clone();
        Box::pin(async move { send(client, request).await })
            as std::pin::Pin<Box<dyn Future<Output = _> + Send>>
    };
    (endpoint, state, task, transport)
}

async fn send(
    client: reqwest::Client,
    request: Request<Vec<u8>>,
) -> StoreResult<Response<Vec<u8>>> {
    let request = reqwest::Request::try_from(request).expect("a journal request");
    let received = client
        .execute(rtk_testkit::s3::sign_request(request))
        .await
        .map_err(|_| StoreError::CommitUnknown)?;
    let mut response = Response::builder().status(received.status());
    *response.headers_mut().expect("an unbuilt response") = received.headers().clone();
    let body = received
        .bytes()
        .await
        .map_err(|_| StoreError::CommitUnknown)?;
    Ok(response.body(body.to_vec()).expect("a received response"))
}

/// The key every journal of a test uses.
pub fn key() -> rtk_store::ObjectKey {
    rtk_store::ObjectKey::new(zeroize::Zeroizing::new([7; 32]))
}

pub fn deployment() -> rtk_store::ObjectJournalDeployment {
    let resources = |name: &str| rtk_store::StoreResources {
        storage: [format!("{name}-storage")].into(),
        credentials: [format!("{name}-role")].into(),
        backup_repositories: [format!("{name}-backup")].into(),
    };
    rtk_store::ObjectJournalDeployment {
        primary: resources("primary"),
        journal: resources("journal"),
        synchronous_ack_domains: ["region-a".into(), "region-b".into()].into(),
        backup_retention_days: 30,
        compliance_retention_days: 37,
    }
}
