//! Independent journals and external witnesses for the PRD §19 restore drills.
#[path = "witness.rs"]
mod external;
use crate::common::{Env, broker_directory, private_file, random16};
use external::witness;
use std::path::Path;

pub fn object_store(endpoint: &str) -> String {
    format!(
        r#"
[journal.object_store]
endpoint = "{endpoint}/bucket/journals"
region = "eu-central-1"
credentials = "object-store.credentials"
ca = "ca.pem"
addresses = ["127.0.0.1"]
retention_days = 37
synchronous_ack_domains = ["zone-a", "zone-b"]
[journal.object_store.primary]
storage = ["broker-disk"]
credentials = ["broker-user"]
backup_repositories = ["backup-bucket"]
[journal.object_store.journal]
storage = ["journal-bucket"]
credentials = ["journal-role"]
"#
    )
}

pub fn copy_directory(from: &Path, to: &Path) {
    broker_directory(to);
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

pub fn credentials(state: &Path) -> String {
    let access = rtk_testkit::credential_api::S3_ACCESS_KEY;
    let secret = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    write_credentials(state, access, &secret);
    secret
}
pub fn write_credentials(state: &Path, access: &str, secret: &str) {
    private_file(
        &state.join("object-store.credentials"),
        format!("{access}\n{secret}\n").as_bytes(),
    );
}

pub type Witnesses = [(rtkd_core::supervisor::Supervisor, tempfile::TempDir); 2];

pub async fn witnesses(
    env: &Env,
    seed: &[u8; 32],
    heads: &Path,
) -> (rtk_broker::witnessing::JournalWitnessing, Witnesses) {
    let registration = rtkd_core::roles::WitnessLogRegistration {
        origin: "small.example/journals".into(),
        key: rtk_broker::BrokerKeys::from_seed(seed, "rtk.broker.kt")
            .unwrap()
            .transparency_key(),
    };
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let (one, s1, w1, a1) = witness(&binary, 81, registration.clone(), &env.ca).await;
    let (two, s2, w2, a2) = witness(&binary, 82, registration.clone(), &env.ca).await;
    let witnessing = rtk_broker::witnessing::JournalWitnessing {
        policy: rtk_kt::WitnessPolicy::new(
            2,
            vec![w1, w2],
            rtk_kt::IndependenceStatement {
                controlling_entity: "broker".into(),
                administrators: vec!["broker-admin".into()],
                hosting_account: "broker-account".into(),
                state_backend: "broker-state".into(),
                infrastructure: vec!["broker-infra".into()],
            },
        )
        .unwrap(),
        origin: registration.origin.clone(),
        retained_heads: heads.to_owned(),
        network: rtk_broker::witnessing::WitnessNetwork {
            ca: vec![env.ca.cert_der().as_ref().to_vec()],
            internal_destinations: vec![
                (format!("https://{a1}"), vec![a1.ip()]),
                (format!("https://{a2}"), vec![a2.ip()]),
            ],
        },
    };

    (witnessing, [(s1, one), (s2, two)])
}

pub fn configure(path: &Path, journal: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    let (before, rest) = text.split_once("[journal.authority]").unwrap();
    let (_, after) = rest.split_once("[trust]").unwrap();
    std::fs::write(path, format!("{before}{journal}\n[trust]{after}")).unwrap();
}
