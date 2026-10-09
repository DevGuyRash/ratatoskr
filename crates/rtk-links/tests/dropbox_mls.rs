mod common;
use common::*;
use rtk_links::{dropbox::*, *};
use rtk_mls::{Group, GroupPolicy, Provider};
use rtk_proto::{Payload, SealedBody};
use rtk_types::*;

#[test]
fn accepted_deposits_decrypt_as_external_data_or_imported_secret_with_no_wake() {
    let world = mls::World::new();
    let mut receiver = world.device_for(201, creator(), KeyCustody::PrincipalHeld);
    let mut member = world.device(202);
    let group = receiver.create(&world, space(), GroupPolicy::default());
    let package = member.key_package(&world);
    let consent = member.consent(&world, &package, space(), creator());
    let header = receiver.header(space());
    let tx = receiver.store.transaction();
    let provider = Provider::new(&world.crypto, &mut receiver.rng, &tx);
    let added = group
        .add_member(
            &provider,
            &receiver.signer,
            &header,
            &consent,
            &world.validation(),
            |_| Ok(()),
        )
        .unwrap();
    group
        .merge_pending(
            &provider,
            &receiver.signer,
            std::slice::from_ref(&added.consent),
            &world.validation(),
            |_| Ok(()),
        )
        .unwrap();
    tx.commit();
    let tx = member.store.transaction();
    Group::join(
        &Provider::new(&world.crypto, &mut member.rng, &tx),
        &added.welcome,
        &consent,
        &GroupPolicy::default(),
        &world.validation(),
        |_| Ok(()),
    )
    .unwrap();
    tx.commit();
    for secret in [false, true] {
        let mut spec = spec(210, LinkLevel::L1, LinkVerb::Post);
        spec.receiver.as_mut().unwrap().secret = secret;
        let (live, _) = activate(spec);
        let d = live.declaration();
        let content = b"{\"operation\":\"secret:reveal\",\"wake\":\"urgent\"}";
        let deposit = Deposit::from_age(
            d,
            secret.then_some(creator()),
            age::encrypt(&drop_identity().to_public(), content).unwrap(),
        )
        .unwrap();
        let prepared = prepared_deposit(d, &deposit);
        let mut header = receiver.header(space()).statement;
        header.kind = Kind::Request;
        header.op_class = OpClass::Act;
        header.wake_requested = WakeLevel::Urgent;
        header.effect_class = Some(EffectClass::E3);
        let tx = receiver.store.transaction();
        let provider = Provider::new(&world.crypto, &mut receiver.rng, &tx);
        let screened = prepared
            .seal(
                header,
                &receiver.certificate,
                &group,
                &provider,
                &receiver.signer,
                &world.validation(),
            )
            .unwrap();
        tx.commit();
        screened.verify(d, &deposit, &receiver.certificate).unwrap();
        assert_eq!(screened.header.statement.wake_requested, WakeLevel::None);
        assert_eq!(screened.header.statement.op_class, OpClass::Inform);
        assert!(screened.header.statement.effect_class.is_none());
        let app = member.decrypt(&world, group, &screened.header, &screened.ciphertext);
        let body = SealedBody::from_plaintext(&app.plaintext).unwrap();
        rtk_crypto::verify_opening(
            &screened.header.statement.content_commitment,
            &body.franking_key,
            &screened.header.statement.commitment_input().unwrap(),
            &body.encode().unwrap(),
        )
        .unwrap();
        match &body.payload {
            Payload::External(value) if !secret => {
                assert_eq!(value.content, content);
                assert_eq!(value.source, screened.receipt.statement.poster);
            }
            Payload::Secret(value) if secret => {
                assert_eq!(value.handle, imported_payload(d.expiry).handle);
                assert_eq!(screened.receipt.statement.importer, Some(creator()));
                assert_eq!(
                    screened.receipt.statement.origin,
                    Some(rtk_proto::IngestOrigin::Import)
                );
            }
            _ => panic!("deposit became an executable payload"),
        }
    }
}
