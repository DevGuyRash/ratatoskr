//! A separate authority renews the credentials it issued (PRD §4.1, §4.7), decided from its own
//! record and as strictly as it issued them.
mod support;

use rtk_authority::Revoke;
use rtk_env::Clock;
use rtk_identity::{overlong, renews};
use rtk_proto::{PrincipalKind, RevocationId, RevocationTarget};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId};
use std::sync::Arc;
use support::Fixture;

#[tokio::test]
async fn a_credential_is_renewed_when_due_and_says_what_it_said() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (agent, _) = f.enroll(&a, 7, PrincipalKind::Agent).await;
    let first = agent.credential.statement;
    let principal = first.principal_id;

    f.clock.advance(DurationMs::from_days(19));
    let early = a.renew_credential(principal).await.unwrap();
    assert_eq!(early.enrollment.credential.statement, first);

    f.clock.advance(DurationMs::from_days(2));
    let renewed = a.renew_credential(principal).await.unwrap();
    let next = renewed.enrollment.credential.statement.clone();
    assert!(renews(&first, &next) && !overlong(next.expiry, f.clock.now()));
    // Asking again gives the same one, and KT names it.
    let again = a.renew_credential(principal).await.unwrap();
    assert_eq!(again.enrollment.credential, renewed.enrollment.credential);
    let identifier = rtk_kt::LookupIdentifier::Principal(principal);
    let rtk_kt::LookupResult::Found(lookup) = a.kt_lookup(identifier).await.unwrap() else {
        panic!("the principal is in KT");
    };
    assert_eq!(lookup.entry.credentials, vec![next]);

    // One that lapsed while nobody asked is renewed as well: its principal did nothing wrong.
    f.clock.advance(DurationMs::from_days(60));
    let late = a.renew_credential(principal).await.unwrap();
    assert!(late.enrollment.credential.statement.expiry > f.clock.now());
}

#[tokio::test]
async fn nobody_who_was_revoked_or_has_no_device_left_is_renewed() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (revoked, _) = f.enroll(&a, 7, PrincipalKind::Agent).await;
    let (stolen, _) = f.enroll(&a, 8, PrincipalKind::Agent).await;
    f.clock.advance(DurationMs::from_days(21));
    let targets = [
        RevocationTarget::Principal(revoked.credential.statement.principal_id),
        RevocationTarget::Device {
            principal: stolen.credential.statement.principal_id,
            device: stolen.certificate.statement.device,
        },
    ];
    for (id, target) in (1..).zip(targets) {
        let command = f.command(Revoke {
            id: RevocationId::from_bytes([id; 16]),
            target,
            compromised_since: None,
        });
        a.revoke(command).await.unwrap();
    }
    for enrolled in [revoked, stolen] {
        let held = enrolled.credential;
        let principal = held.statement.principal_id;
        let refused = a.renew_credential(principal).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::NotAdmitted);
        let record = a.principal(principal).await.unwrap();
        assert_eq!(record.enrollment.credential, held);
    }
    let nobody = PrincipalId::from_bytes([99; 16]);
    assert!(a.renew_credential(nobody).await.is_err());
}

#[tokio::test]
async fn what_the_authority_dated_ahead_is_taken_back_once_its_clock_is_right() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (renewed, _) = f.enroll(&a, 7, PrincipalKind::Agent).await;
    let renewed = renewed.credential.statement.principal_id;
    let right = f.clock.now();
    f.clock.advance(DurationMs::from_days(60));
    // One credential is renewed, and one first issued, two months ahead.
    a.renew_credential(renewed).await.unwrap();
    let (issued, _) = f.enroll(&a, 8, PrincipalKind::Agent).await;
    let issued = issued.credential.statement.principal_id;
    f.clock.set(right);
    for principal in [renewed, issued] {
        let record = a.renew_credential(principal).await.unwrap();
        let held = record.enrollment.credential.statement;
        assert!(held.issued_at <= right && !overlong(held.expiry, right));
        // Asking again changes nothing any more.
        let again = a.renew_credential(principal).await.unwrap();
        assert_eq!(again.enrollment.credential.statement, held);
    }
}
