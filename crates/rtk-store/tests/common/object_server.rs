pub use rtk_testkit::s3::fake_s3;

pub fn sign(
    request: reqwest::Request,
) -> std::future::Ready<rtk_store::StoreResult<reqwest::Request>> {
    std::future::ready(Ok(rtk_testkit::s3::sign_request(request)))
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
