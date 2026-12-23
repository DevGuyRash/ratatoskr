//! An external witness: the shipped `rtkd` witness role in its own supervised process.
use rtk_kt::{IndependenceStatement, WitnessRecord};
use rtkd_core::{
    process::ProcessRole,
    roles::{WitnessConfiguration, WitnessLogRegistration},
    supervisor::{ChildSpec, RestartPolicy, Supervisor, SupervisorPlan},
};
use std::{io::Write, sync::Arc, time::Duration};

pub async fn witness(
    binary: &std::path::Path,
    seed: u8,
    initial: WitnessLogRegistration,
    ca: &rtk_testkit::TestCa,
) -> (
    tempfile::TempDir,
    Supervisor,
    WitnessRecord,
    std::net::SocketAddr,
) {
    let state = tempfile::tempdir().unwrap();
    let name = format!("external-witness-{seed}");
    let public = rtkd_core::roles::witness_public_key(state.path(), &name)
        .await
        .unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    drop(socket);
    let declaration = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed([seed; 32]),
        rtk_crypto::KeyClass::Witness,
    );
    let record = WitnessRecord {
        name,
        public_key: public,
        declared_operator: format!("operator-{seed}"),
        declared_infrastructure: format!("infra-{seed}"),
        cosigning_endpoint: format!("https://{address}/witness"),
        independence: IndependenceStatement {
            controlling_entity: format!("operator-{seed}"),
            administrators: vec![format!("admin-{seed}")],
            hosting_account: format!("account-{seed}"),
            state_backend: format!("state-{seed}"),
            infrastructure: vec![format!("infra-{seed}")],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap();
    let certificate = ca.issue_localhost();
    let directory = state.path().join("witness");
    use std::os::unix::fs::OpenOptionsExt;
    let mut key = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("tls-key.der"))
        .unwrap();
    key.write_all(certificate.key_der().secret_der()).unwrap();
    key.sync_all().unwrap();
    drop(key);
    std::fs::write(
        directory.join("configuration.rce"),
        rtk_codec::to_vec(&WitnessConfiguration {
            record: record.clone(),
            initial_log: initial,
            listen: address,
            certificates: certificate
                .chain()
                .into_iter()
                .map(|c| c.as_ref().to_vec())
                .collect(),
        })
        .unwrap(),
    )
    .unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan {
            executable: binary.to_owned(),
            children: vec![ChildSpec {
                role: ProcessRole::Witness,
                required: true,
            }],
        },
        RestartPolicy {
            start_timeout: Duration::from_secs(60),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        state.path().to_owned(),
    )
    .unwrap();
    supervisor
        .role(ProcessRole::Witness)
        .unwrap()
        .wait_running()
        .await
        .unwrap();
    (state, supervisor, record, address)
}
