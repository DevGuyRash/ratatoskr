#![cfg(unix)]
#[path = "ops_identity_tokens.rs"]
#[allow(dead_code, unused_imports)]
mod fixture;
use rtk_api::{dto::*, ops};
use std::{path::Path, sync::Arc};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "broker") {
        #[cfg(target_os = "linux")]
        if let Some(index) = args.iter().position(|arg| arg == "--parent-pid") {
            rtkd_core::process::prepare_managed_child(args[index + 1].parse().unwrap()).unwrap();
        }
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(broker(&args));
    } else {
        tokio::runtime::Runtime::new().unwrap().block_on(members());
    }
}
async fn broker(args: &[String]) {
    let index = args.iter().position(|arg| arg == "--config").unwrap();
    let path = Path::new(&args[index + 1]);
    let directory = path.parent().unwrap();
    let config: toml::Value = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let listen = config["server"]["listen"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![std::fs::read(directory.join("tls.der")).unwrap().into()],
        zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
    )
    .unwrap();
    let broker = rtk_sdk::local_broker::listen(
        directory,
        &identity,
        None,
        Arc::new(rtk_env::SystemClock),
        listen,
    )
    .await
    .unwrap();
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .unwrap()
        .recv()
        .await;
    broker.shutdown().await;
}
fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        other => panic!("expected completed: {other:?}"),
    }
}
async fn members() {
    let (alice, bob, _) = fixture::member_pair().await;
    let a = alice.runtime.endpoint();
    let b = bob.runtime.endpoint();
    let mut create = fixture::support_create();
    create.template = "template.team".parse().unwrap();
    create.history_policy = HistoryPolicy::None;
    let space = completed(alice.call::<ops::SpaceCreate>(&create).await);
    let rtk_sdk::JoinDecision::Offer(offer) = b
        .consider_invitation(
            a.invite(space.space, bob.runtime.principal())
                .await
                .unwrap(),
        )
        .await
        .unwrap()
    else {
        panic!("fixture admission consent");
    };
    let pending = a.admit(*offer).await.unwrap();
    a.bind_native_admission(pending).await.unwrap();
    alice.runtime.start_embedded_broker().await.unwrap();
    let client = alice.runtime.sequencer().await.unwrap();
    a.commit_native_change(&client, pending.commit)
        .await
        .unwrap();
    b.accept_welcome(a.welcome(pending).await.unwrap())
        .await
        .unwrap();
    assert_eq!(a.space_info(space.space).await.unwrap().members.len(), 2);
    let removed = completed(
        alice
            .call::<ops::SpaceRemove>(&MemberRequest {
                space: space.space,
                principal: bob.runtime.principal(),
            })
            .await,
    );
    assert!(removed.seq.0 > 0);
    assert!(
        !a.space_info(space.space)
            .await
            .unwrap()
            .members
            .contains(&bob.runtime.principal())
    );
    let left = alice
        .call::<ops::SpaceLeave>(&SpaceRequest { space: space.space })
        .await;
    assert!(matches!(
        left.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::LeavePending,
            ..
        }
    ));
    assert_eq!(
        a.space_info(space.space).await.unwrap().state,
        rtk_sdk::SpaceState::Leaving
    );
    use rtk_types::HasOutcome;
    assert_eq!(
        a.send(rtk_sdk::Compose::new(
            space.space,
            a.space_info(space.space).await.unwrap().main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "test.after-leave".into(),
                body: vec![]
            })
        ))
        .await
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    alice.close().await;
    bob.close().await;
}
