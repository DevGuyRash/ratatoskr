//! Two independently operated witness roles for the §7.6–7.7 daemon journeys.
#[path = "witness.rs"]
mod service;
use rtk_broker::witnessing::{JournalWitnessing, WitnessNetwork};
use rtk_kt::{IndependenceStatement, WitnessPolicy};
use rtkd_core::{roles::WitnessLogRegistration, supervisor::Supervisor};

pub struct Witnesses {
    pub config: JournalWitnessing,
    _services: [Supervisor; 2],
    _directories: [tempfile::TempDir; 3],
}

pub async fn start(broker: &std::path::Path) -> Witnesses {
    let binary = crate::support::binary("rtkd", "rtkd").await;
    let ca = rtk_testkit::TestCa::new();
    let registration = WitnessLogRegistration {
        origin: "independent.example/journals".into(),
        key: rtk_sdk::local_broker::kt_trust(broker).unwrap().log_key,
    };
    let (one, first, north, a) = service::witness(&binary, 81, registration.clone(), &ca).await;
    let (two, second, south, b) = service::witness(&binary, 82, registration.clone(), &ca).await;
    let host = IndependenceStatement {
        controlling_entity: "broker".into(),
        administrators: vec!["broker-admin".into()],
        hosting_account: "broker-account".into(),
        state_backend: "broker-storage".into(),
        infrastructure: vec!["broker-infra".into()],
    };
    let retained = tempfile::tempdir().unwrap();
    Witnesses {
        config: JournalWitnessing {
            policy: WitnessPolicy::new(2, vec![north, south], host).unwrap(),
            origin: registration.origin,
            retained_heads: retained.path().join("heads.rce"),
            network: WitnessNetwork {
                ca: vec![ca.cert_der().to_vec()],
                internal_destinations: [a, b]
                    .map(|addr| (format!("https://{addr}"), vec![addr.ip()]))
                    .into(),
            },
        },
        _services: [first, second],
        _directories: [one, two, retained],
    }
}
