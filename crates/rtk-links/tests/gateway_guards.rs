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
        &ledger_from_event(event, None),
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

    let mut other_link = d.clone();
    other_link.link = id(233);
    assert_eq!(
        gateway
            .serve(
                request(Some(&header)),
                ready_facts(&facts()),
                || async { read(&other_link, 233) },
                &clock,
                &pool(),
                &authorize
            )
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        calls.get(),
        0,
        "a read for another link must not reach the broker"
    );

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

#[tokio::test]
async fn gateway_deposit_checks_method_current_facts_and_signed_permit_fields() {
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let credential = GatewayCredential::generate(&mut SeededRng::from_u64(240));
    let header = credential.authorization();
    let live = activate(spec(240, LinkLevel::L3, LinkVerb::Post)).0;
    let d = live.declaration().clone();
    let gateway = GatewayStore::new(
        rtk_store::EndpointStore::in_memory().unwrap(),
        NewLink::new(live, None, Some(credential.verifier())).unwrap(),
        d.gateway.as_ref().unwrap().principal,
        key.verifying_key(),
    )
    .unwrap();
    let content = || zeroize::Zeroizing::new(b"gateway post guard tests".to_vec());
    let clock = rtk_env::ManualClock::new(NOW);
    let request = |method| ServeRequest {
        link: d.link,
        method,
        authorization: Some(&header),
        gateway: None,
        ip: IpClass::Public,
    };
    let calls = Cell::new(0);
    let authorize = |claim: PostRequest, deposit: dropbox::Deposit| {
        calls.set(calls.get() + 1);
        // What leaves the gateway is sealed to the receiver, and is what the claim names.
        assert_eq!(claim.deposit_digest, deposit.digest().unwrap());
        assert_eq!(
            deposit
                .open_external(&d, &drop_identity())
                .unwrap()
                .as_slice(),
            content().as_slice()
        );
        std::future::ready(Ok(Signed::sign(
            PostPermit {
                request: claim,
                redemption: 1,
                at: NOW,
            },
            &key,
        )
        .unwrap()))
    };
    let rid = RequestId::from_bytes([240; 16]);
    for denial in 0..6 {
        let mut f = facts();
        match denial {
            1 => f.delegate_authorized = false,
            2 => f.burn_synchronized = false,
            3 => f.burned = true,
            4 => f.creator_authorized = false,
            5 => clock.set(d.expiry),
            _ => {}
        }
        let method = if denial == 0 {
            Method::Get
        } else {
            Method::Post
        };
        assert_eq!(
            gateway
                .deposit(
                    request(method),
                    rid,
                    content(),
                    ready_facts(&f),
                    &clock,
                    &pool(),
                    &authorize
                )
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        assert_eq!(
            calls.get(),
            0,
            "inadmissible posts must not reach the broker"
        );
        clock.set(NOW);
    }
    for field in 0..3 {
        let result = gateway
            .deposit(
                request(Method::Post),
                rid,
                content(),
                ready_facts(&facts()),
                &clock,
                &pool(),
                |claim, _| async {
                    let mut permit = PostPermit {
                        request: claim,
                        redemption: 1,
                        at: NOW,
                    };
                    match field {
                        0 => permit.request.request = RequestId::from_bytes([241; 16]),
                        1 => permit.at = d.expiry,
                        _ => permit.redemption = 0,
                    }
                    Ok(Signed::sign(permit, &key).unwrap())
                },
            )
            .await;
        // The broker redeemed the link for something, so this is no refusal.
        assert_eq!(
            result.unwrap_err().outcome(),
            Outcome::OutcomeUnknown { reason: None }
        );
    }
    // Without the credential a fault of the gateway looks like a link that is not there; with it,
    // the poster is told that there is a fault.
    let stranger = ServeRequest {
        authorization: None,
        ..request(Method::Post)
    };
    for (request, outcome) in [
        (stranger, Outcome::NotFound),
        (request(Method::Post), Outcome::PolicyInputStale),
    ] {
        let stale = std::future::ready(Err(rtk_links::Error::new(
            Outcome::PolicyInputStale,
            "stale facts",
        )));
        let result = gateway
            .deposit(request, rid, content(), stale, &clock, &pool(), &authorize)
            .await;
        assert_eq!(result.unwrap_err().outcome(), outcome);
    }
    assert_eq!(
        gateway
            .deposit(
                request(Method::Post),
                rid,
                content(),
                ready_facts(&facts()),
                &clock,
                &pool(),
                &authorize
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(calls.get(), 1);

    // Once the broker has the deposit it can already have redeemed it. The
    // lookup deadline cannot replace its late permit with a refusal.
    let slow = gateway
        .deposit(
            request(Method::Post),
            rid,
            content(),
            ready_facts(&facts()),
            &clock,
            &pool(),
            |claim, deposit| {
                let answer = authorize(claim, deposit);
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    answer.await
                }
            },
        )
        .await;
    assert_eq!(slow.unwrap(), 1);
    assert_eq!(calls.get(), 2);
}
