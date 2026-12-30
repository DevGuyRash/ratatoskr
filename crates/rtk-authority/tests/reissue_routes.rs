mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_identity::EnrollmentProof;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

type SA = Authority<SqlitePrimaryStore, SqliteJournalStore, MemoryKeyStore>;

struct Reissue {
    a: SA,
    f: Fixture,
    old: EnrollmentResult,
    old_key: SigningKey,
    notice: ReissueNotice,
}

async fn reissued() -> Reissue {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (old, old_key) = f.enroll(&a, 90, PrincipalKind::Human).await;
    let op = old.credential.statement.principal_id;
    let successor = f.plan(91, PrincipalKind::Human);
    let command = f.command(f.reidentification(op, successor.clone()));
    let (ticket, notice) = a.reidentify(command, &mut f.rng).await.unwrap();
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let new_device = DeviceId::from_bytes([92; 16]);
    let proof = EnrollmentProof::sign(&ticket.ticket, &ticket.token, new_device, &key).unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device: new_device,
            principal: notice.new,
            device_key: key.verifying_key(),
            client_class: successor.client_class,
            key_custody: successor.key_custody.clone(),
            admitted_by: Admitter::Device(new_device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    let (submission, confirmation) = f.human_submission(&ticket.ticket, cert, &key, None);
    let issued = a
        .enroll_human(ticket.token, proof, submission, confirmation)
        .await
        .unwrap();
    assert!(!old.credential.statement.reissued);
    assert!(issued.credential.statement.reissued);
    Reissue {
        a,
        f,
        old,
        old_key,
        notice,
    }
}

impl Reissue {
    async fn device_veto(&self) -> std::result::Result<(), Outcome> {
        let veto = Signed::sign(
            ReissueVeto {
                old: self.notice.old,
                new: self.notice.new,
                device: self.old.certificate.statement.device,
            },
            &self.old_key,
        )
        .unwrap();
        self.a.veto_reissue(veto).await.map_err(|e| e.outcome())
    }
    async fn recovery_veto(&self) -> std::result::Result<(), Outcome> {
        let statement = RecoveryReissueVeto {
            old: self.notice.old,
            new: self.notice.new,
        };
        let signature = self.f.recovery[&self.notice.old].sign(&statement).unwrap();
        self.a
            .veto_reissue_by_recovery(Signed {
                statement,
                signature,
            })
            .await
            .map_err(|e| e.outcome())
    }
    async fn assert_veto(&mut self, old_already_revoked: bool) {
        assert!(
            self.a
                .reissue_notice(self.notice.new)
                .await
                .unwrap()
                .unwrap()
                .vetoed
        );
        self.f.clock.advance(
            defaults::CONTROLLER_OBJECTION_WINDOW.saturating_add(DurationMs::from_millis(1)),
        );
        assert_eq!(
            self.a
                .finalize_reissue(self.notice.new)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(
            self.a.principal(self.notice.old).await.unwrap().revoked,
            old_already_revoked
        );
    }
}

/// N1: every route the vetoed party (operator / successor holder) has before a veto.
#[tokio::test]
async fn successor_actions_cannot_disable_the_old_identity_veto() {
    // (a) pre-consume every system ID in the operator's namespace
    let mut r = reissued().await;
    let (throwaway, _) = r.f.enroll(&r.a, 95, PrincipalKind::Human).await;
    let finalize_digest = tagged_digest(
        "ratatoskr.authority.finalize-reissue",
        &(r.notice.old, r.notice.new, r.notice.ticket),
    )
    .unwrap();
    for id in [
        RevocationId::from_bytes(*r.notice.new.as_bytes()),
        RevocationId::from_bytes(finalize_digest[..16].try_into().unwrap()),
    ] {
        let cmd = r.f.command(Revoke {
            id,
            target: RevocationTarget::Device {
                principal: throwaway.credential.statement.principal_id,
                device: throwaway.certificate.statement.device,
            },
            compromised_since: None,
        });
        if id.as_bytes()[0] & 0x80 == 0 {
            r.a.revoke(cmd).await.unwrap();
        } else {
            assert_eq!(
                r.a.revoke(cmd).await.unwrap_err().outcome(),
                Outcome::PolicyDenied
            );
        }
    }
    r.device_veto().await.unwrap();
    r.assert_veto(false).await;

    // (b) operator revokes the successor principal first (arbitrary ID), with a handle issued
    let mut r = reissued().await;
    let cmd = r.f.command(HandleAction::Issue {
        principal: r.notice.new,
        handle: "succ@example.org".into(),
    });
    r.a.manage_handle(cmd).await.unwrap();
    let cmd = r.f.command(Revoke {
        id: RevocationId::from_bytes([77; 16]),
        target: RevocationTarget::Principal(r.notice.new),
        compromised_since: None,
    });
    r.a.revoke(cmd).await.unwrap();
    r.device_veto().await.unwrap();
    r.assert_veto(false).await;

    // (c) operator re-identifies the successor onward (new -> new2) before the veto
    let mut r = reissued().await;
    let next = r.f.plan(93, PrincipalKind::Human);
    let cmd = r.f.command(r.f.reidentification(r.notice.new, next));
    let chained =
        r.a.reidentify(cmd, &mut r.f.rng)
            .await
            .map(|_| ())
            .map_err(|e| e.outcome());
    chained.unwrap();
    r.device_veto().await.unwrap();
    r.assert_veto(false).await;

    // (d) operator revokes the vetoing device first; recovery veto remains
    let mut r = reissued().await;
    let cmd = r.f.command(Revoke {
        id: RevocationId::from_bytes([78; 16]),
        target: RevocationTarget::Device {
            principal: r.notice.old,
            device: r.old.certificate.statement.device,
        },
        compromised_since: None,
    });
    r.a.revoke(cmd).await.unwrap();
    assert_eq!(r.device_veto().await.unwrap_err(), Outcome::PolicyDenied);
    r.recovery_veto().await.unwrap();
    r.assert_veto(false).await;

    // (e) operator revokes the old principal outright, then the recovery veto
    let mut r = reissued().await;
    let cmd = r.f.command(Revoke {
        id: RevocationId::from_bytes([79; 16]),
        target: RevocationTarget::Principal(r.notice.old),
        compromised_since: None,
    });
    r.a.revoke(cmd).await.unwrap();
    r.device_veto().await.unwrap();
    r.recovery_veto().await.unwrap();
    r.assert_veto(true).await;
}
