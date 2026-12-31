//! PRD §12.3. The member proxy has space-wide send. The broker must still check the
//! delegate's narrower capability at acceptance, including time spent waiting in an outbox.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_policy::{CapabilityClaims, CapabilityIssuer, OperationRegistry, Right};
use rtk_proto::{CapabilityRef, SendAccepted};
use rtk_types::{DurationMs, Outcome, ThreadId};

on_both! {
    a_proxy_may_send_only_in_the_granted_thread_until_expiry => scoped;
}

async fn scoped(env: Env) {
    use std::sync::Arc;
    let start = now();
    let clock = Arc::new(rtk_env::ManualClock::new(start));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Default::default()
        })
        .await;
    let mut proxy = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut peer = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut proxy, &mut [&mut peer]).await;
    let thread = ThreadId::from_bytes([5; 16]);
    let issuer = CapabilityIssuer::from_bytes(&[42; 32]);
    let audience = format!("space:{}", space.to_bare_string());
    let holder =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Session)
            .verifying_key()
            .to_bytes();
    let mut claims = CapabilityClaims::new(
        audience.clone(),
        audience,
        holder,
        [Right::new("send").unwrap()],
        start,
        start.saturating_add(DurationMs::from_mins(1)),
    );
    claims.scopes = [format!("space:{space}"), format!("thread:{thread}")].into();
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            start,
            &claims,
            &mut rtk_crypto::OsRng,
        )
        .unwrap();
    // The signed header of the proxy commits to the verification key, holder and exact Biscuit.
    let proof = CapabilityRef(
        rtk_codec::to_vec(&(
            issuer.root().unwrap(),
            holder,
            CapabilityRef(token.to_bytes()),
        ))
        .unwrap(),
    );
    let send = |client: &Client, target| {
        let body = b"reply";
        let header = altered_header(&client.id, space, &Spec::text(), body, |h| {
            h.thread = target;
            h.capability_ref = Some(proof.clone());
        });
        message_with(header, space, 1, body)
    };
    let valid = send(&proxy, thread);
    open_or_refusal::<SendAccepted>(&proxy.call(&valid).await).unwrap();
    let outside = send(&proxy, ThreadId::from_bytes([6; 16]));
    let wrong = proxy.call(&outside).await;
    clock.advance(DurationMs::from_mins(2));
    let late = send(&proxy, thread);
    let expired = proxy.call(&late).await;
    assert_eq!(refused(&wrong), Outcome::PolicyDenied);
    assert_eq!(refused(&expired), Outcome::PolicyDenied);
    proxy.close().await;
    peer.close().await;
    broker.stop().await;
}
