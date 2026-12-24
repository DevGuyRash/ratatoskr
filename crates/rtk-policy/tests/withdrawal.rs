//! Signed withdrawal of broken mechanisms (PRD §23.4, spec 17 CN-11/CN-12): only a release
//! signer of the deployment withdraws a mechanism, a withdrawal is kept for good, and the
//! withdrawn mechanism is refused with its own outcome.
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_policy::{CapabilityWithdrawal, Withdrawals, adapter_capability};
use rtk_proto::Signed;
use rtk_types::capabilities::CapabilityId;
use rtk_types::{Outcome, Timestamp};

fn id(text: &str) -> CapabilityId {
    text.parse().unwrap()
}

fn statement(capability: CapabilityId, at: u64, reason: &str) -> CapabilityWithdrawal {
    CapabilityWithdrawal {
        capability,
        withdrawn_at: Timestamp::from_millis(at),
        reason: reason.into(),
    }
}

#[test]
fn only_a_release_signer_withdraws_and_a_withdrawal_is_kept() {
    let mut rng = SeededRng::from_u64(77);
    let release = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let stranger = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let signers = [release.verifying_key()];
    let jwt = adapter_capability("jwt").unwrap();
    let mut withdrawals = Withdrawals::default();
    assert_eq!(withdrawals.check(&jwt), Ok(()));

    // Another release signer's statement is not this deployment's.
    let forged = Signed::sign(statement(jwt.clone(), 5_000, "reflects"), &stranger).unwrap();
    assert!(withdrawals.apply(&forged, &signers).is_err());
    assert_eq!(withdrawals.check(&jwt), Ok(()));

    let signed = Signed::sign(statement(jwt.clone(), 5_000, "reflects"), &release).unwrap();
    assert_eq!(withdrawals.apply(&signed, &signers), Ok(true));
    assert_eq!(
        withdrawals.check(&jwt),
        Err(Outcome::CapabilityWithdrawn { id: jwt.clone() })
    );
    // Applying it again changes nothing; it stays withdrawn.
    assert_eq!(withdrawals.apply(&signed, &signers), Ok(false));
    assert_eq!(withdrawals.statements().count(), 1);
    assert!(withdrawals.is_withdrawn(&jwt));
    assert!(!withdrawals.is_withdrawn(&adapter_capability("sshsig").unwrap()));
}

#[test]
fn a_withdrawal_names_a_withdrawable_mechanism_and_a_reason() {
    let release = SigningKey::generate(&mut SeededRng::from_u64(78), KeyClass::ReleaseSigner);
    let signers = [release.verifying_key()];
    let mut withdrawals = Withdrawals::default();
    let refused = |withdrawals: &mut Withdrawals, statement| {
        let signed = Signed::sign(statement, &release).unwrap();
        withdrawals.apply(&signed, &signers).is_err()
    };
    // An identifier the registry does not know is not a mechanism.
    assert!(refused(
        &mut withdrawals,
        statement(id("no.such.thing"), 5_000, "x")
    ));
    assert!(refused(
        &mut withdrawals,
        statement(id("secret.adapter"), 5_000, "x")
    ));
    // A reason is required.
    assert!(refused(
        &mut withdrawals,
        statement(id("locator"), 5_000, " ")
    ));
    assert_eq!(withdrawals.statements().count(), 0);
    // A broken mandatory-security mechanism is withdrawn like any other (§23.4): from then on it
    // is refused, never negotiated around.
    let mandatory = rtk_proto::mandatory().next().unwrap().capability_id();
    let signed = Signed::sign(statement(mandatory.clone(), 5_000, "forgeable"), &release).unwrap();
    assert_eq!(withdrawals.apply(&signed, &signers), Ok(true));
    assert_eq!(
        withdrawals.check(&mandatory),
        Err(Outcome::CapabilityWithdrawn { id: mandatory })
    );
    // A registered optional capability is withdrawable.
    let signed = Signed::sign(statement(id("locator"), 5_000, "broken"), &release).unwrap();
    assert_eq!(withdrawals.apply(&signed, &signers), Ok(true));
    // The identifiers the registry withdrew are refused without any statement.
    assert_eq!(
        Withdrawals::default().check(&id("secret.s2")),
        Err(Outcome::CapabilityWithdrawn {
            id: id("secret.s2")
        })
    );
}

/// A withdrawal only ever forbids, and an endpoint that drops one goes on using what is broken. So
/// the date the release signer gave it, by a clock that may be ahead, keeps none from counting.
#[test]
fn a_withdrawal_counts_whatever_its_date_says() {
    let release = SigningKey::generate(&mut SeededRng::from_u64(79), KeyClass::ReleaseSigner);
    let mut withdrawals = Withdrawals::default();
    let signed = Signed::sign(statement(id("locator"), u64::MAX, "broken"), &release).unwrap();
    assert_eq!(
        withdrawals.apply(&signed, &[release.verifying_key()]),
        Ok(true)
    );
    assert!(withdrawals.is_withdrawn(&id("locator")));
}
