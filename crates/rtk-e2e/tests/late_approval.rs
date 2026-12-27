//! §7.11 and §6.9. This test is also the sandbox launcher, like rtkd.
#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[cfg(target_os = "linux")]
#[path = "../../rtkd-core/tests/support/member_daemon.rs"]
mod member_daemon;
#[cfg(target_os = "linux")]
#[path = "support/secret_parties.rs"]
mod parties;
#[cfg(target_os = "linux")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[cfg(target_os = "linux")]
use rtk_bridges::{Platform, outbound::operation_descriptors};

#[cfg(target_os = "linux")]
mod world {
    pub struct Base {
        pub world: super::deployment::Deployment,
        pub alice: super::sdk::Member,
        pub a: std::sync::Arc<rtk_sdk::BrokerClient>,
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Some(code) = rtkd_core::sandbox::reexec_entry().unwrap() {
        std::process::exit(code);
    }
    if std::env::args().any(|arg| arg == "--list") {
        println!("late_approval: test");
        return;
    }
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(late_approval())
        })
        .unwrap()
        .join()
        .unwrap();
    println!("test late_approval ... ok");
    println!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out");
}

#[cfg(target_os = "linux")]
async fn late_approval() {
    use parties::*;
    use rtk_api::{dto::*, ops};
    use rtk_proto::{Payload, PrincipalKind};
    use rtk_testkit::{canary::Canary, credential_api::CredentialApi};
    use rtk_types::{EnforcementClass, KeyCustody, Outcome};
    use rtkd_core::{
        custody::{CustodianPeer, NetworkProvision, PinnedDestination},
        process::ProcessRole,
        supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
    };
    use std::{sync::Arc, time::Duration};
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let world = deployment::Deployment::start().await;
    let mut maker = world
        .member(9411, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    let phone = maker.link_device(&world.pki, 9412).await;
    let approver = world
        .member(9413, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    let state = rtk_testkit::private_tempdir().unwrap();
    let value = Canary::generate(&mut rtk_crypto::OsRng);
    let api = CredentialApi::start(&world.ca, value.value()).await;
    let provision = NetworkProvision {
        ca: world.ca.cert_der().to_vec(),
        postgres: None,
        destinations: vec![PinnedDestination {
            origin: api.origin(),
            addresses: vec!["127.0.0.1".parse().unwrap()],
            spki: api.spki(),
        }],
    };
    std::fs::write(
        state.path().join("custodian-network.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    // The custodian verifies the feed of this deployment's broker.
    let broker = rtkd_core::endpoint::RemoteBrokerProvision {
        endpoint: format!("wss://127.0.0.1:{}/v1/ws", world.port),
        ca: world.ca.cert_der().to_vec(),
        broker: world.pki.broker.verifying_key(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        anchor: rtk_sdk::local_broker::TrustAnchor {
            org: world.pki.org,
            root: world.pki.root.verifying_key(),
            authorities: vec![world.pki.authority_cert.clone()],
            namespace: None,
            probationary: false,
            generation: 0,
            signers: None,
        },
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&broker).unwrap(),
    )
    .unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&binary),
        RestartPolicy {
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        state.path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let mut owner = Party::resume(&world, maker, state, Some(CustodianPeer::Local(role))).await;
    let mut signer = Party::start(&world, approver, None).await;
    sdk::introduce(&owner.member, &signer.member).await;
    eventually("the local custodian to be certified", || async {
        owner
            .endpoint()
            .kt_entry(None, 1)
            .await
            .unwrap()
            .is_some_and(|entry| !entry.custodian_keys.is_empty())
    })
    .await;
    let mut template = world.pki.template(rtk_policy::SpaceTemplate::Team);
    template.policy.approvals_on_e3 = true;
    let space = owner
        .endpoint()
        .create_space(
            template.sign(&world.pki.release).unwrap(),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    world.publish(&owner.member, &owner.client, space).await;
    world
        .join(&owner.member, &owner.client, &signer.member, space)
        .await;
    for party in [&owner, &signer] {
        sdk::confirm_growth(&party.member, space).await;
        party
            .endpoint()
            .acknowledge_membership(space, None)
            .await
            .unwrap();
        party
            .endpoint()
            .record_posture(phone.endpoint.posture(phone.device).await.unwrap().unwrap())
            .await
            .unwrap();
    }
    publish(&world, &mut [&mut owner, &mut signer]).await;
    confer(&owner, &owner, space, &["secret:create", "secret:use"]).await;
    let mut metadata = credential(space, VALUE_LEN, &[(owner.member.principal, 2)], &[]);
    metadata["policy"]["contained_uses"][0]["destination"]["origin"] = api.origin().into();
    let plan = put(&owner, metadata).await.unwrap();
    let handle = give(&owner, &phone, plan, value.value()).await;
    let input = RunRequest {
        command: vec![
"/usr/bin/sh".into(),
"-c".into(),
r#"curl --fail --silent --show-error -H "Authorization: Bearer $CREDENTIAL" "$1/resource""#.into(),"tool".into(),api.origin()],
        secrets:vec![SecretMount{environment_name:"CREDENTIAL".into(),handle,destination:api.origin()}],
        enforcement:EnforcementClass::X2,budget:None,
    };
    let first = owner.daemon.call::<ops::Run>(&input).await.reply;
    assert!(
        matches!(
            first,
            Reply::Reported {
                outcome: Outcome::TimedOut,
                ..
            }
        ),
        "{first:?}"
    );
    assert_eq!(api.authorized(), 0);
    let reviewer = signer.endpoint();
    let (message, request) = tokio::time::timeout(PATIENCE, async {
        loop {
            for row in reviewer.history(space).await.unwrap() {
                if let Ok(body) = reviewer.body(row.message).await
                    && let Payload::ApprovalRequest(question) = body.payload
                {
                    return (row.message, question.request_id);
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let signed = reviewer
        .decide_approval(ApprovalDecisionRequest {
            message,
            decision: ApprovalDecisionView::Approve,
        })
        .await
        .unwrap();
    let seq = signer
        .client
        .wait_accepted(signed, sdk::WAIT)
        .await
        .unwrap();
    let endpoint = owner.endpoint();
    let arrived = endpoint.space_info(space).await.unwrap().cursor >= seq;
    let second = owner.daemon.call::<ops::Run>(&input).await.reply;
    let Reply::Completed { result } = second else {
        let caught_up = endpoint.space_info(space).await.unwrap().cursor >= seq;
        let status = endpoint.approval_status(RequestRef { space, request }).await.unwrap();
        let mut other = 0;
        for row in reviewer.history(space).await.unwrap() {
            if let Ok(body) = reviewer.body(row.message).await
                && let Payload::ApprovalRequest(question) = body.payload
                && question.request_id != request
            {
                other += 1;
            }
        }
        panic!("{second:?}, reached decision before retry={arrived}, after={caught_up}, matching answers={}, other requests={other}", status.answers.len())
    };
    assert_eq!(result.exit, Some(0), "{result:?}");
    assert!(result.output.contains(r#""authorized":true"#));
    assert_eq!(api.authorized(), 1);
    signer.stop().await;
    let _held = owner.stop().await;
    supervisor.shutdown().await.unwrap();
}
