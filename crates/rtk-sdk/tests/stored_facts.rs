//! Identity facts an endpoint stored before device-key rotations existed read back byte for
//! byte after it reopens, and their device chain still verifies (architecture §4.2, §19). The
//! earlier shape is spelled out here independently of the current type.

mod common;

use common::{Member, system_pki};
use rtk_crypto::VerifyingKey;
use rtk_identity::IdentityAuthorityKeyCertificate;
use rtk_proto::{PrincipalCredential, PrincipalKind, Signed};
use rtk_sdk::{
    ChainEntry, DeviceRemoval, KtProof, PrincipalFacts, RecoveryBinding, RecoveryChange,
};
use serde::Serialize;

#[derive(Serialize)]
struct LegacyFacts<'a> {
    credential: &'a Signed<PrincipalCredential>,
    authority: &'a IdentityAuthorityKeyCertificate,
    chain: &'a Vec<ChainEntry>,
    recovery_key: &'a Option<VerifyingKey>,
    recovery_binding: &'a Option<Signed<RecoveryBinding>>,
    recovery_changes: &'a Vec<RecoveryChange>,
    kt: &'a Vec<KtProof>,
    removals: &'a Vec<DeviceRemoval>,
}

fn legacy(facts: &PrincipalFacts) -> Vec<u8> {
    rtk_codec::to_vec(&LegacyFacts {
        credential: &facts.credential,
        authority: &facts.authority,
        chain: &facts.chain,
        recovery_key: &facts.recovery_key,
        recovery_binding: &facts.recovery_binding,
        recovery_changes: &facts.recovery_changes,
        kt: &facts.kt,
        removals: &facts.removals,
    })
    .unwrap()
}

#[tokio::test]
async fn facts_stored_before_rotations_read_back_after_the_endpoint_reopens() {
    let pki = system_pki();
    let mut alice = Member::enroll(&pki, 7101, PrincipalKind::Agent).await;
    let bob = Member::enroll(&pki, 7102, PrincipalKind::Agent).await;
    alice
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    assert!(bob.facts.rotations.is_empty());

    // The store holds Bob's facts as an endpoint written before rotations stored them.
    let earlier = legacy(&bob.facts);
    rtk_store::EndpointStore::open(&alice.db)
        .unwrap()
        .with_txn(|tx| {
            let updated = tx
                .execute(
                    "UPDATE sdk_records SET value = ?1 WHERE kind = 'peer' AND key = ?2",
                    (&earlier, bob.principal.as_bytes().as_slice()),
                )
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))?;
            assert_eq!(updated, 1);
            Ok(())
        })
        .unwrap();

    alice.reopen(&pki).await;
    let facts = alice.endpoint.identity_facts(bob.principal).await.unwrap();
    assert_eq!(facts, bob.facts);
    assert_eq!(rtk_codec::to_vec(&facts).unwrap(), earlier);
    assert_eq!(
        alice
            .endpoint
            .identity_devices(bob.principal)
            .await
            .unwrap(),
        vec![bob.facts.chain[0].certificate.clone()]
    );
    // Facts are stored again in the shape they were read in.
    alice.endpoint.record_principal(facts).await.unwrap();
    alice.reopen(&pki).await;
    assert_eq!(
        rtk_codec::to_vec(&alice.endpoint.identity_facts(bob.principal).await.unwrap()).unwrap(),
        earlier
    );
}
