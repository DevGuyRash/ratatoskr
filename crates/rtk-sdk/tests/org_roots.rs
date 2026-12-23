//! Live pinned org trust (§18.6): an org root rotates only with the old root and the org's
//! signer threshold, the rotation reaches members through the spaces they share, and a declared
//! compromise makes the org's admissions stale until the root is re-pinned out of band.
mod common;

use common::{Member, WAIT, eventually, introduce, join};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::{
    IdentityAuthorityKeyCertificate, OrgRootRotation, OrgRootStatement, RootCompromiseStatement,
    SignedOrgRootRotation,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, JoinDecision, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_root_is_relayed_and_a_compromised_one_makes_admissions_stale() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9301, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9302, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9303, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    // What the authority key signed and this endpoint did not issue itself is told apart (§18.6).
    let known = alice
        .endpoint
        .issued_credentials(pki.authority.verifying_key())
        .await
        .unwrap();
    let principals = |held: &[rtk_sdk::IssuedCredential]| -> std::collections::BTreeSet<_> {
        held.iter()
            .map(|held| held.credential.principal_id)
            .collect()
    };
    assert_eq!(principals(&known.issued), [alice.principal].into());
    assert_eq!(
        principals(&known.strangers),
        [bob.principal, carol.principal].into()
    );
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;

    // The old root and the org's signer threshold sign the rotation; the org re-certifies its
    // online key under the new root.
    let now = pki.now();
    let new_root = SigningKey::generate(&mut SeededRng::from_u64(9310), KeyClass::OrgRoot);
    let mut rotation = SignedOrgRootRotation::sign(
        OrgRootRotation {
            org: pki.org,
            old_root: pki.root.verifying_key(),
            new_root: new_root.verifying_key(),
            generation: 1,
            issued_at: now,
            signers: pki.signers(),
        },
        &pki.root,
    )
    .unwrap();
    let unsigned = rotation.clone();
    rotation.add_signer(&pki.authority).unwrap();
    let recertified = IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        pki.authority_cert.issued_at,
        now.saturating_add(DurationMs::from_days(30)),
        &new_root,
    )
    .unwrap();
    let statement = OrgRootStatement::Rotation {
        rotation,
        authorities: vec![recertified],
    };
    // Without the org's signer it does not verify.
    let unsigned = OrgRootStatement::Rotation {
        rotation: unsigned,
        authorities: Vec::new(),
    };
    assert!(alice.endpoint.relay_org_root(unsigned).await.is_err());
    assert!(
        alice
            .endpoint
            .relay_org_root(statement.clone())
            .await
            .unwrap()
    );
    assert!(!alice.endpoint.relay_org_root(statement).await.unwrap());
    let rotated = alice.endpoint.org_root(pki.org).await.unwrap();
    assert_eq!(rotated.key(), new_root.verifying_key());
    assert_eq!(rotated.generation(), 1);
    // The member of the shared space applies the relayed rotation.
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .org_root(pki.org)
            .await
            .is_ok_and(|root| root.key() == new_root.verifying_key())
    })
    .await;
    // Credentials of the org still verify through the re-certified authority key.
    alice
        .endpoint
        .record_principal(carol.facts.clone())
        .await
        .unwrap();

    // The new root declares itself compromised: from then on the org's admissions are stale.
    let compromise = Signed::sign(
        RootCompromiseStatement {
            org: pki.org,
            root: new_root.verifying_key(),
            compromised_since: now,
        },
        &new_root,
    )
    .unwrap();
    assert!(
        bob.endpoint
            .relay_org_root(OrgRootStatement::Compromise(compromise))
            .await
            .unwrap()
    );
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .org_root_compromised_since(pki.org)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("carol's manifest admits the join")
    };
    assert_eq!(
        alice.endpoint.admit(*offer).await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
}
