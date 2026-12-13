#[path = "common/archive.rs"]
mod archive;
mod common;
use archive::archives;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archives_on_sqlite() {
    let pki = common::system_pki();
    archives(&pki, &pki.sqlite_broker(), false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archive_whose_source_does_not_read_is_not_failed_for_good() {
    let pki = common::system_pki();
    archives(&pki, &pki.sqlite_broker(), true).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archives_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    archives(&pki, &broker, false).await;
}
