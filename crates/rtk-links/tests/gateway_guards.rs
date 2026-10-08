mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{gateway::*, machine::*, serving::*, *};
use rtk_proto::{LedgerId, Signed};
use rtk_types::*;
use std::cell::Cell;
use zeroize::Zeroizing;

fn read(d: &Declaration, n: u8) -> Result<GatewayRead> {
    let body = Zeroizing::new(b"gateway content".to_vec());
    let ledger = LedgerId::from_bytes([n; 16]);
    let event =
        GatewayRead::disclosure_event(d, &body, ledger, attempt(n), &effect_key(), &signer())?;
    GatewayRead::authorized(
        d,
        &ledger_from_event(event),
        ledger,
        body,
        &effect_key(),
        NOW,
    )
}

#[tokio::test]
async fn gateway_authenticates_before_journaling_and_checks_each_permit() {
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let (link, credential) = row(234, LinkLevel::L3, RetrievalMode::Repeatable);
    let d = link.declaration().clone();
    let header = credential.unwrap().authorization();
    let gateway = GatewayStore::new(
        rtk_store::EndpointStore::in_memory().unwrap(),
        link,
        d.gateway.as_ref().unwrap().principal,
        key.verifying_key(),
    )
    .unwrap();
    let clock = rtk_env::ManualClock::new(NOW);
    let request = |authorization| ServeRequest {
        link: d.link,
        method: Method::Get,
        authorization,
        gateway: None,
        ip: IpClass::Public,
    };
    let intents = Cell::new(0);
    let calls = Cell::new(0);
    let authorize = |claim| {
        calls.set(calls.get() + 1);
        std::future::ready(Ok(Signed::sign(
            ReadPermit {
                request: claim,
                at: NOW,
            },
            &key,
        )
        .unwrap()))
    };
    let wrong = GatewayCredential::generate(&mut SeededRng::from_u64(999)).authorization();
    for authorization in [None, Some(wrong.as_str())] {
        let response = gateway
            .serve(
                request(authorization),
                ready_facts(&facts()),
                || async {
                    intents.set(intents.get() + 1);
                    read(&d, 234)
                },
                &clock,
                &pool(),
                &authorize,
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
        assert_eq!(response.body().as_slice(), pages::NOT_FOUND);
        assert_eq!(
            intents.get(),
            0,
            "anonymous requests must not journal disclosures"
        );
        assert_eq!(calls.get(), 0);
    }
    let mut burned = facts();
    burned.burned = true;
    assert_eq!(
        gateway
            .serve(
                request(Some(&header)),
                ready_facts(&burned),
                || async {
                    intents.set(intents.get() + 1);
                    read(&d, 234)
                },
                &clock,
                &pool(),
                &authorize
            )
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(intents.get(), 0);

    // A valid signature cannot authorize a different request.
    assert_eq!(
        gateway
            .serve(
                request(Some(&header)),
                ready_facts(&facts()),
                || async { read(&d, 235) },
                &clock,
                &pool(),
                |mut claim| async {
                    claim.link = id(235);
                    Ok(Signed::sign(
                        ReadPermit {
                            request: claim,
                            at: NOW,
                        },
                        &key,
                    )
                    .unwrap())
                }
            )
            .await
            .unwrap()
            .status(),
        404
    );

    // A read journaled for a different immutable scope cannot be used here.
    let mut other = d.clone();
    other.scope =
        rtk_proto::ApprovalScope::Resolved(vec![(Seq(2), HeaderDigest::from_bytes([2; 32]))]);
    assert_eq!(
        gateway
            .serve(
                request(Some(&header)),
                ready_facts(&facts()),
                || async { read(&other, 236) },
                &clock,
                &pool(),
                &authorize
            )
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(calls.get(), 0);

    assert_eq!(
        gateway
            .serve(
                request(Some(&header)),
                ready_facts(&facts()),
                || async { read(&d, 237) },
                &clock,
                &pool(),
                |claim| async {
                    Ok(Signed::sign(
                        ReadPermit {
                            request: claim,
                            at: d.expiry,
                        },
                        &key,
                    )
                    .unwrap())
                }
            )
            .await
            .unwrap()
            .status(),
        404
    );

    // The gateway's own durable reservation stops a reused intent even if the broker
    // returned another valid permit.
    for status in [200, 404] {
        let response = gateway
            .serve(
                request(Some(&header)),
                ready_facts(&facts()),
                || async {
                    intents.set(intents.get() + 1);
                    read(&d, 238)
                },
                &clock,
                &pool(),
                &authorize,
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    assert_eq!(calls.get(), 1);
}

#[test]
fn gateway_installation_requires_the_named_principal() {
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    assert!(
        GatewayStore::new(
            rtk_store::EndpointStore::in_memory().unwrap(),
            row(239, LinkLevel::L3, RetrievalMode::Repeatable).0,
            creator(),
            key.verifying_key()
        )
        .is_err()
    );
}
