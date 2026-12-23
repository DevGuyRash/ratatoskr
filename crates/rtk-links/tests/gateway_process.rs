mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{gateway::*, machine::*, serving::*, *};
use rtk_proto::{BrokerId, LedgerId, Scope, Signed};
use rtk_store::*;
use rtk_types::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

fn post_link() -> (NewLink, GatewayCredential) {
    let credential = GatewayCredential::generate(&mut SeededRng::from_u64(121));
    let (live, _) = activate(spec(121, LinkLevel::L3, LinkVerb::Post));
    (
        NewLink::new(live, None, Some(credential.verifier())).unwrap(),
        credential,
    )
}

async fn send(stream: &mut rtk_ipc::LocalStream, bytes: &[u8]) {
    stream
        .write_u32(bytes.len().try_into().unwrap())
        .await
        .unwrap();
    stream.write_all(bytes).await.unwrap();
}
async fn receive(stream: &mut rtk_ipc::LocalStream) -> Vec<u8> {
    let len = stream.read_u32().await.unwrap();
    assert!(len < 8192);
    let mut bytes = vec![0; len as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    bytes
}
#[tokio::test]
async fn gateway_process_never_sends_plaintext_or_bearer_to_broker_and_obeys_revoke() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("broker.sock");
    let listener = rtk_ipc::PeerListener::bind(&socket, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let journal = SqliteJournalStore::in_memory().unwrap();
    let clock = rtk_env::ManualClock::new(NOW);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
    primary
        .advance_generation(space(), lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(Scope::Space(space()), lease.generation, lease.holder)
        .await
        .unwrap();
    let store = LinkStore {
        primary: &primary,
        authority: &journal,
        space: space(),
        lease,
        restore: &RestoreDecision::Serve,
        clock: &clock,
        apply: apply_authority::<<SqlitePrimaryStore as JournalApplier>::ApplyTxn>,
    };
    store
        .create(
            row(120, LinkLevel::L3, RetrievalMode::Repeatable).0,
            vec![1],
        )
        .await
        .unwrap();
    store.create(post_link().0, vec![1]).await.unwrap();
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let broker = BrokerSigner {
        id: lease.holder,
        key: &key,
        compute: pool(),
    };
    let gateway_cert = rtk_proto::DeviceCertificate {
        principal: PrincipalId::from_bytes([4; 16]),
        ..certificate()
    };
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "separate_gateway_endpoint"])
        .env("RTK_LINKS_GATEWAY_SOCKET", &socket)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (mut stream, peer) =
        tokio::time::timeout(std::time::Duration::from_secs(30), listener.accept())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(peer.pid, child.id());
    for turn in 0..2 {
        let bytes = receive(&mut stream).await;
        assert!(
            !bytes
                .windows(b"gateway-only content".len())
                .any(|w| w == b"gateway-only content")
        );
        let request: Signed<ReadRequest> = rtk_codec::from_slice(&bytes).unwrap();
        if turn == 1 {
            store.revoke(id(120), true, false).await.unwrap();
        }
        let result = store
            .authorize_gateway(
                request,
                gateway_cert.clone(),
                ready_facts(&facts()),
                &broker,
            )
            .await
            .map_err(|e| e.outcome());
        assert_eq!(result.is_ok(), turn == 0);
        send(&mut stream, &rtk_codec::to_vec(&result).unwrap()).await;
    }
    for turn in 0..2 {
        let bytes = receive(&mut stream).await;
        assert!(
            !bytes
                .windows(b"gateway-only deposit".len())
                .any(|w| w == b"gateway-only deposit")
        );
        let (request, deposit): (Signed<PostRequest>, dropbox::Deposit) =
            rtk_codec::from_slice(&bytes).unwrap();
        if turn == 1 {
            store.revoke(id(121), true, false).await.unwrap();
        }
        let result = async {
            let claim = request.statement.clone();
            let posted = store
                .post_through_gateway(
                    request,
                    gateway_cert.clone(),
                    deposit.clone(),
                    &facts(),
                    &broker,
                )
                .await?;
            let queue::PostResult::Stands(id, _) = posted else {
                return Err(Error::new(Outcome::NotFound, "refused"));
            };
            let taken = store
                .accept_deposit(
                    id,
                    acceptance(&deposit),
                    receiver_of(&deposit),
                    &facts(),
                    &broker,
                )
                .await?;
            let deposits::DepositResult::Redeemed { redemption, .. } = taken else {
                panic!("a waiting deposit of a live box: {taken:?}")
            };
            store.post_permit(claim, redemption, &broker).await
        }
        .await
        .map_err(|e: Error| e.outcome());
        assert_eq!(result.is_ok(), turn == 0);
        send(&mut stream, &rtk_codec::to_vec(&result).unwrap()).await;
    }
    assert_eq!(store.inspect(id(121)).await.unwrap().redemptions(), 1);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(30), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}
#[tokio::test]
async fn separate_gateway_endpoint() {
    let Some(socket) = std::env::var_os("RTK_LINKS_GATEWAY_SOCKET") else {
        return;
    };
    let mut stream = rtk_ipc::connect_stream(socket).await.unwrap();
    assert_eq!(
        rtk_ipc::peer_credentials(&stream).unwrap().uid,
        rtk_ipc::current_user_id()
    );
    let private = EndpointStore::in_memory().unwrap();
    let (link, credential) = row(120, LinkLevel::L3, RetrievalMode::Repeatable);
    let declaration = link.declaration().clone();
    let authorization = credential.unwrap().authorization();
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let gateway = GatewayStore::new(
        private,
        link,
        PrincipalId::from_bytes([4; 16]),
        key.verifying_key(),
    )
    .unwrap();
    let clock = rtk_env::ManualClock::new(NOW.saturating_add(DurationMs::from_millis(1)));
    for turn in 0..2 {
        let prepare_read = || async {
            let body = Zeroizing::new(b"gateway-only content".to_vec());
            let lid = LedgerId::from_bytes([130 + turn; 16]);
            let event = GatewayRead::disclosure_event(
                &declaration,
                &body,
                lid,
                attempt(130 + turn),
                &effect_key(),
                &signer(),
            )
            .unwrap();
            let ledger = ledger_from_event(event, None);
            GatewayRead::authorized(&declaration, &ledger, lid, body, &effect_key(), NOW)
        };
        let request = ServeRequest {
            link: id(120),
            method: Method::Get,
            authorization: Some(&authorization),
            gateway: Some(PrincipalId::from_bytes([4; 16])),
            ip: IpClass::Public,
        };
        let response = gateway
            .serve(
                request,
                ready_facts(&facts()),
                prepare_read,
                &clock,
                &pool(),
                |claim| async {
                    let frame = Signed::sign(claim, &signer()).unwrap();
                    let bytes = rtk_codec::to_vec(&frame).unwrap();
                    assert!(
                        !bytes
                            .windows(authorization.len())
                            .any(|w| w == authorization.as_bytes())
                    );
                    send(&mut stream, &bytes).await;
                    let reply = receive(&mut stream).await;
                    let result: std::result::Result<Signed<ReadPermit>, Outcome> =
                        rtk_codec::from_slice(&reply).unwrap();
                    result.map_err(|o| Error::new(o, "broker liveness"))
                },
            )
            .await
            .unwrap();
        if turn == 0 {
            assert_eq!(response.body().as_slice(), b"gateway-only content");
        } else {
            assert_eq!(response.status(), 404);
        }
    }
    let (link, credential) = post_link();
    let declaration = link.declaration().clone();
    let authorization = credential.authorization();
    let gateway = GatewayStore::new(
        EndpointStore::in_memory().unwrap(),
        link,
        PrincipalId::from_bytes([4; 16]),
        key.verifying_key(),
    )
    .unwrap();
    let deposit = dropbox::Deposit::seal_external(&declaration, b"gateway-only deposit").unwrap();
    for turn in 0..2 {
        let request = ServeRequest {
            link: id(121),
            method: Method::Post,
            authorization: Some(&authorization),
            gateway: None,
            ip: IpClass::Public,
        };
        let response = gateway
            .deposit(
                request,
                RequestId::from_bytes([140 + turn; 16]),
                &deposit,
                ready_facts(&facts()),
                &clock,
                &pool(),
                |claim| async {
                    let frame = Signed::sign(claim, &signer()).unwrap();
                    let bytes = rtk_codec::to_vec(&(frame, &deposit)).unwrap();
                    assert!(
                        !bytes
                            .windows(authorization.len())
                            .any(|w| w == authorization.as_bytes())
                    );
                    send(&mut stream, &bytes).await;
                    let result: std::result::Result<Signed<PostPermit>, Outcome> =
                        rtk_codec::from_slice(&receive(&mut stream).await).unwrap();
                    result.map_err(|o| Error::new(o, "broker deposit"))
                },
            )
            .await;
        if turn == 0 {
            assert_eq!(response.unwrap(), 1);
        } else {
            assert_eq!(response.unwrap_err().outcome(), Outcome::NotFound);
        }
    }
}
