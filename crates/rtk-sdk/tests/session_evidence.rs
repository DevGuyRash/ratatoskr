//! PRD §23.2 and §23.4: a selected identifier and verified evidence are independent.
mod common;

use common::{Member, WAIT};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_labels::evidence::{
    EvidenceKind, EvidenceManifest, EvidenceRun, ResultRecord, ResultTarget, RunOutcome,
    VerifiedManifest,
};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, Connector};
use rtk_types::{CapabilityId, HasOutcome, Outcome};

struct Deployment<C> {
    connector: C,
    broker: VerifyingKey,
    required: Vec<CapabilityId>,
    evidence: Option<VerifiedManifest>,
}

impl<C: Connector> Connector for Deployment<C> {
    type Transport = C::Transport;

    fn required_proven(&self) -> &[CapabilityId] {
        &self.required
    }

    fn broker_evidence(&self, broker: &VerifyingKey) -> Option<&VerifiedManifest> {
        self.evidence.as_ref().filter(|_| broker == &self.broker)
    }

    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        self.connector.connect().await
    }
}

// Synthetic collector records for this in-memory broker only.
fn evidence(pki: &common::Pki, id: &CapabilityId, build: [u8; 32]) -> VerifiedManifest {
    let config = "fixture";
    let records = [
        EvidenceKind::Rehearsal,
        EvidenceKind::RuntimeFaultInjectionAndTrace,
        EvidenceKind::IndependentReview {
            reviewer: "fixture reviewer".into(),
            scope: "fixture broker".into(),
            usability_record: None,
        },
    ]
    .into_iter()
    .enumerate()
    .map(|(index, kind)| {
        let case = format!("fixture-{index}");
        let run = EvidenceRun {
            build_hash: build,
            configuration: config.into(),
            case: case.clone(),
            completed_at: pki.now(),
            target: ResultTarget::Capability(id.clone()),
            kind,
            outcome: RunOutcome::Passed,
        };
        ResultRecord::from_artifact(case, &rtk_codec::to_vec(&run).unwrap()).unwrap()
    })
    .collect();
    let mut manifest = EvidenceManifest::from_results(build, config, records).unwrap();
    manifest.signature = Some(
        pki.release
            .sign(
                StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
                &manifest,
            )
            .unwrap(),
    );
    manifest
        .verify(&pki.release.verifying_key(), &build, config)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broker_proof_must_cover_the_selected_identifier() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9892, PrincipalKind::Human).await;
    let locator: CapabilityId = "locator".parse().unwrap();
    let register = "register".parse().unwrap();
    // The broker offers locator and register but not the bridged pair.
    let pair: CapabilityId = "space.bridged-pair".parse().unwrap();
    let build = rtk_crypto::sha256(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
    for (required, manifest) in [
        (locator.clone(), None),
        (locator.clone(), Some(evidence(&pki, &locator, [9; 32]))),
        (locator.clone(), Some(evidence(&pki, &register, build))),
        (pair.clone(), Some(evidence(&pki, &pair, build))),
    ] {
        let client = BrokerClient::start(
            member.endpoint.clone(),
            Deployment {
                connector: broker.connector(),
                broker: pki.broker.verifying_key(),
                required: vec![required.clone()],
                evidence: manifest,
            },
        );
        assert_eq!(
            client.connected(WAIT).await.unwrap_err().outcome(),
            Outcome::UnsupportedRequirement { id: required }
        );
        client.close().await;
    }
    let client = BrokerClient::start(
        member.endpoint.clone(),
        Deployment {
            connector: broker.connector(),
            broker: pki.broker.verifying_key(),
            required: vec![locator.clone()],
            evidence: Some(evidence(&pki, &locator, build)),
        },
    );
    client.connected(WAIT).await.unwrap();
    client.close().await;
}
